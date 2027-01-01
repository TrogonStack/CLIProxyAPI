package natsstore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"time"

	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
)

// maxSaveAttempts bounds how often a save reloads the remote value and reapplies
// its changes after losing a revision race.
const maxSaveAttempts = 5

// conflictPause is the pause after the first lost race. It doubles with every other one.
const conflictPause = 25 * time.Millisecond

// AuthStore keeps credentials in the auth bucket, one key per credential file,
// with the file bytes as the value. The bucket is the source of truth; files
// under authDir only exist so serializers that write to a path keep working.
type AuthStore struct {
	kv      *KV
	authDir string

	mu      sync.Mutex
	entries map[string]*authEntry
}

// NewAuthStore creates a store over the auth bucket that renders files under authDir.
func NewAuthStore(kv *KV, authDir string) (*AuthStore, error) {
	abs, err := filepath.Abs(authDir)
	if err != nil {
		return nil, fmt.Errorf("nats store: resolve auth directory: %w", err)
	}
	if err := os.MkdirAll(abs, 0o700); err != nil {
		return nil, fmt.Errorf("nats store: create auth directory: %w", err)
	}
	return &AuthStore{kv: kv, authDir: abs, entries: make(map[string]*authEntry)}, nil
}

// AuthDir returns the directory credential files are rendered into.
func (s *AuthStore) AuthDir() string { return s.authDir }

// Snapshot reads every credential and remembers what is stored for later saves. The
// caller must write what it returns to the spool, since a watched change up to these
// revisions counts as applied. Listing alone must not use it.
func (s *AuthStore) Snapshot(ctx context.Context) ([]Entry, error) {
	entries, err := s.kv.List(ctx)
	if err != nil {
		return nil, err
	}
	listed := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		listed[entry.ID] = struct{}{}
		s.withEntry(entry.ID, func(e *authEntry) {
			if e.held == nil {
				e.noteStored(entry.Revision, entry.Value)
			}
		})
	}
	for _, id := range s.knownIDs() {
		if _, ok := listed[id]; !ok {
			s.withEntry(id, func(e *authEntry) { e.revision, e.stored = 0, nil })
		}
	}
	return entries, nil
}

// List returns every stored credential.
func (s *AuthStore) List(ctx context.Context) ([]*cliproxyauth.Auth, error) {
	entries, err := s.kv.List(ctx)
	if err != nil {
		return nil, err
	}
	auths := make([]*cliproxyauth.Auth, 0, len(entries))
	for _, entry := range entries {
		path, err := s.absoluteAuthPath(entry.ID)
		if err != nil {
			log.WithError(err).Warnf("nats store: skipping auth %s outside spool", entry.ID)
			continue
		}
		metadata := make(map[string]any)
		if err := json.Unmarshal(entry.Value, &metadata); err != nil {
			log.WithError(err).Warnf("nats store: skipping auth %s with invalid json", entry.ID)
			continue
		}
		cliproxyauth.NormalizeCredentialMetadata(metadata)
		if err := cliproxyauth.ValidateAuthWeight(&cliproxyauth.Auth{Metadata: metadata}); err != nil {
			log.WithError(err).Warnf("nats store: skipping auth %s with invalid weight", entry.ID)
			continue
		}
		provider := strings.TrimSpace(valueAsString(metadata["type"]))
		if provider == "" {
			provider = "unknown"
		}
		attr := map[string]string{
			cliproxyauth.AttributePath:          path,
			cliproxyauth.AttributeSourceBackend: cliproxyauth.AuthSourceNATS,
		}
		if email := strings.TrimSpace(valueAsString(metadata["email"])); email != "" {
			attr["email"] = email
		}
		id := filepath.ToSlash(filepath.Clean(entry.ID))
		auth := &cliproxyauth.Auth{
			ID:         id,
			Provider:   provider,
			FileName:   id,
			Label:      labelFor(metadata),
			Status:     cliproxyauth.StatusActive,
			Attributes: attr,
			Metadata:   metadata,
			CreatedAt:  entry.Modified,
			UpdatedAt:  entry.Modified,
		}
		cliproxyauth.ApplyCustomHeadersFromMetadata(auth)
		if disabled, ok := metadata["disabled"].(bool); ok && disabled {
			auth.Disabled = true
			auth.Status = cliproxyauth.StatusDisabled
		}
		auths = append(auths, auth)
	}
	return auths, nil
}

// Save renders the credential file and stores it with a revision check. When
// another writer got there first, the remote value is reloaded, its
// user-configured fields are merged into the credential and the save repeats.
//
// Newer credentials are never given up for older ones. A refresh of credentials that
// were replaced meanwhile, by an upload or a sign-in, gives way to those. A credential
// still holding tokens that were since rotated takes the current ones, and one that
// was deleted stays deleted. Only a save ctx marks as a replacement ignores all this.
//
// While the bucket cannot be reached the credential is held and stored later. The
// error is still returned.
func (s *AuthStore) Save(ctx context.Context, auth *cliproxyauth.Auth) (string, error) {
	if auth == nil {
		return "", fmt.Errorf("nats store: auth is nil")
	}
	cliproxyauth.NormalizeCredentialMetadata(auth.Metadata)
	if err := cliproxyauth.ValidateAuthWeight(auth); err != nil {
		return "", fmt.Errorf("nats store: %w", err)
	}
	path, err := s.resolveAuthPath(auth)
	if err != nil {
		return "", err
	}
	id, err := s.relativeAuthID(path)
	if err != nil {
		return "", err
	}

	e := s.entry(id)
	e.mu.Lock()
	defer e.mu.Unlock()

	// Runtime updates must not recreate a disabled credential that was
	// deliberately removed. Login and migration callers mark the save when
	// creating a missing disabled credential is intentional.
	if auth.Disabled && e.held == nil && !cliproxyauth.HasAuthCreationIntent(ctx) {
		if _, err := s.kv.Get(ctx, id); errors.Is(err, ErrNotFound) {
			return "", nil
		} else if err != nil && e.revision == 0 {
			return "", err
		}
	}

	replacement := cliproxyauth.IsCredentialReplacement(ctx)
	// What an outage held back comes first, so this save builds on it.
	errHeld := s.storeHeld(ctx, id, e)
	if e.deleted && !replacement {
		log.Warnf("nats store: auth %s was deleted, dropping the update", id)
		return "", s.dropSave(path, e, auth)
	}

	// Rendering consumes these, so a repeated attempt restores them.
	storage, patch := auth.Storage, auth.CodexRefreshPatch
	untouched := untouchedFields(cliproxyauth.RefreshedFrom(ctx), auth)
	var data, base []byte
	var baseRevision uint64
	for attempt := range maxSaveAttempts {
		base, baseRevision = e.stored, e.revision
		if !replacement {
			known := e.latest()
			switch {
			case patch == nil && refreshedFromOther(cliproxyauth.RefreshedFrom(ctx), auth, known):
				log.Warnf("nats store: auth %s was replaced while it was refreshed, keeping the stored credentials", id)
				return adopted(path, s.takeStored(path, e, auth, known), errHeld)
			case patch == nil && known != nil && e.gaveUp(authSecrets(auth)):
				if !sameIdentity(auth.Metadata, decodeCredential(known)) {
					return adopted(path, s.takeStored(path, e, auth, known), errHeld)
				}
				if err := adoptTokens(auth, known); err != nil {
					return "", err
				}
				storage = nil
			}
			untouched.keep(auth, known, e.removed)
		}
		if data, err = s.render(ctx, path, auth); err != nil {
			return "", err
		}
		if e.held != nil {
			// The bucket is still out of reach.
			e.hold(data)
			return "", errHeld
		}
		rev, err := s.write(ctx, id, data, e.revision)
		if err == nil {
			e.noteStored(rev, data)
			s.finishSave(auth, path)
			return path, nil
		}
		if !errors.Is(err, ErrConflict) {
			e.hold(data)
			return "", err
		}

		afterConflict(ctx, attempt)
		current, err := s.kv.Get(ctx, id)
		switch {
		case errors.Is(err, ErrNotFound):
			e.noteDeleted()
			if !replacement {
				log.Warnf("nats store: auth %s was removed by another writer, dropping the update", id)
				return "", s.dropSave(path, e, auth)
			}
		case err != nil:
			e.hold(data)
			return "", err
		default:
			e.noteStored(current.Revision, current.Value)
			if err := s.adoptRemote(path, current.Value, auth); err != nil {
				return "", err
			}
		}
		auth.Storage, auth.CodexRefreshPatch = storage, patch
	}
	// Others keep changing it. The credential may hold the only copy of new tokens. Only a
	// replacement may go over the last change, which the data was not made from.
	if replacement {
		base, baseRevision = e.stored, e.revision
	}
	e.holdFrom(data, base, baseRevision)
	return "", &ConflictError{Bucket: s.kv.bucket, ID: id}
}

// adopted is the result of a save given up for a known credential. That one may itself
// still wait to be stored, which the caller must hear about.
func adopted(path string, err, errHeld error) (string, error) {
	if err = errors.Join(err, errHeld); err != nil {
		return "", err
	}
	return path, nil
}

// afterConflict waits a moment before a lost write is repeated. A replicated bucket may
// answer reads from a server the winning write has not reached yet.
func afterConflict(ctx context.Context, attempt int) {
	select {
	case <-ctx.Done():
	case <-time.After(conflictPause << attempt):
	}
}

// write stores data over the expected revision, or creates it when that is zero.
func (s *AuthStore) write(ctx context.Context, id string, data []byte, expected uint64) (uint64, error) {
	if expected == 0 {
		return s.kv.Create(ctx, id, data)
	}
	return s.kv.Update(ctx, id, data, expected)
}

// takeStored gives up a save in favor of the stored credential, which replaces the
// caller's copy as a whole: mixing the two could pair one account with another's tokens.
func (s *AuthStore) takeStored(path string, e *authEntry, auth *cliproxyauth.Auth, stored []byte) error {
	metadata := decodeCredential(stored)
	if metadata == nil {
		return fmt.Errorf("nats store: the stored credential is not valid JSON")
	}
	e.noteReplaced(authSecrets(auth))
	auth.Metadata = metadata
	adoptDisabled(auth, metadata)
	auth.Storage = nil
	if err := writeSpoolFile(path, stored); err != nil {
		return fmt.Errorf("nats store: write the stored credential: %w", err)
	}
	s.finishSave(auth, path)
	return nil
}

// dropSave gives up a save of a credential that no longer exists. Its file is removed,
// since the file watcher would take a leftover for a new credential.
func (s *AuthStore) dropSave(path string, e *authEntry, auth *cliproxyauth.Auth) error {
	e.noteReplaced(authSecrets(auth))
	if err := removeSpoolFile(path); err != nil {
		return fmt.Errorf("nats store: remove the file of a deleted credential: %w", err)
	}
	return nil
}

// adoptRemote makes the remote value the local file and folds its
// user-configured fields into the credential about to be saved again.
func (s *AuthStore) adoptRemote(path string, remote []byte, auth *cliproxyauth.Auth) error {
	if err := writeFileAtomic(path, remote); err != nil {
		return fmt.Errorf("nats store: write reloaded auth file: %w", err)
	}
	var existing map[string]any
	if err := json.Unmarshal(remote, &existing); err == nil {
		cliproxyauth.MergeExistingAuthMetadata(auth, existing)
	}
	return nil
}

// adoptTokens gives the credential the token fields of the stored value and
// keeps everything else it was about to save.
func adoptTokens(auth *cliproxyauth.Auth, stored []byte) error {
	var current map[string]any
	if err := json.Unmarshal(stored, &current); err != nil {
		return fmt.Errorf("nats store: decode stored credential: %w", err)
	}
	merged := make(map[string]any, len(current)+len(auth.Metadata))
	for key, value := range current {
		merged[key] = value
	}
	for key, value := range auth.Metadata {
		if !isSecretField(key) {
			merged[key] = value
		}
	}
	auth.Metadata = merged
	// The storage object would write the replaced tokens again.
	auth.Storage = nil
	return nil
}

// untouchedByRefresh tells which fields a refresh left as they were. It is asked before
// the save takes over anything from others, which would pass for a change of the refresh.
type untouchedByRefresh struct {
	disabled bool
	field    func(key string) bool
}

func untouchedFields(from, auth *cliproxyauth.Auth) *untouchedByRefresh {
	if from == nil {
		return nil
	}
	result := maps.Clone(auth.Metadata)
	return &untouchedByRefresh{
		disabled: from.Disabled == auth.Disabled,
		field: func(key string) bool {
			return key != "disabled" && !isSecretField(key) && jsonOf(from.Metadata[key]) == jsonOf(result[key])
		},
	}
}

// keep takes the fields a refresh did not change from the stored credential. A refresh
// runs for seconds on the copy it started from, and somebody may have disabled or edited
// the credential in the meantime. A field missing there is only dropped when somebody
// removed it, since a replica can hold some it never stored.
func (u *untouchedByRefresh) keep(auth *cliproxyauth.Auth, known []byte, removed map[string]struct{}) {
	stored := decodeCredential(known)
	if u == nil || stored == nil || auth.Metadata == nil {
		return
	}
	if u.disabled {
		adoptDisabled(auth, stored)
	}
	// Stored under its former name, a field is still there.
	cliproxyauth.NormalizeCredentialMetadata(stored)
	for key, value := range stored {
		if u.field(key) && jsonOf(auth.Metadata[key]) != jsonOf(value) {
			auth.Metadata[key] = value
		}
	}
	for key := range removed {
		if _, kept := stored[cliproxyauth.CanonicalCredentialMetadataKey(key)]; !kept && u.field(key) {
			delete(auth.Metadata, key)
		}
	}
}

func adoptDisabled(auth *cliproxyauth.Auth, stored map[string]any) {
	disabled, ok := stored["disabled"].(bool)
	if !ok || disabled == auth.Disabled {
		return
	}
	auth.Disabled = disabled
	if disabled {
		auth.Status = cliproxyauth.StatusDisabled
	} else if auth.Status == cliproxyauth.StatusDisabled {
		auth.Status = cliproxyauth.StatusActive
	}
}

func jsonOf(value any) string {
	raw, err := json.Marshal(value)
	if err != nil {
		return ""
	}
	return string(raw)
}

func (s *AuthStore) finishSave(auth *cliproxyauth.Auth, path string) {
	if auth.Attributes == nil {
		auth.Attributes = make(map[string]string)
	}
	auth.Attributes[cliproxyauth.AttributePath] = path
	auth.Attributes[cliproxyauth.AttributeSourceBackend] = cliproxyauth.AuthSourceNATS
	if strings.TrimSpace(auth.FileName) == "" {
		auth.FileName = auth.ID
	}
}

// render writes the credential file and returns exactly the bytes it holds.
func (s *AuthStore) render(ctx context.Context, path string, auth *cliproxyauth.Auth) ([]byte, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("nats store: create auth directory: %w", err)
	}
	if handled, err := cliproxyauth.PersistCodexAuthFile(ctx, path, auth); handled {
		if err != nil {
			return nil, err
		}
	} else {
		switch {
		case auth.Storage != nil:
			if auth.Metadata == nil {
				auth.Metadata = make(map[string]any)
			}
			auth.Metadata["disabled"] = auth.Disabled
			if setter, ok := auth.Storage.(interface{ SetMetadata(map[string]any) }); ok {
				setter.SetMetadata(auth.Metadata)
			}
			if err := auth.Storage.SaveTokenToFile(path); err != nil {
				return nil, err
			}
		case auth.Metadata != nil:
			auth.Metadata["disabled"] = auth.Disabled
			raw, err := json.Marshal(auth.Metadata)
			if err != nil {
				return nil, fmt.Errorf("nats store: marshal metadata: %w", err)
			}
			existing, err := os.ReadFile(path)
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				return nil, fmt.Errorf("nats store: read existing metadata: %w", err)
			}
			if err != nil || !sameJSON(existing, raw) {
				if err := writeFileAtomic(path, raw); err != nil {
					return nil, fmt.Errorf("nats store: write auth file: %w", err)
				}
			}
		default:
			return nil, fmt.Errorf("nats store: nothing to persist for %s", auth.ID)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("nats store: read rendered auth file: %w", err)
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("nats store: rendered auth file for %s is empty", auth.ID)
	}
	return data, nil
}

// Delete removes the stored value and the credential file. The delete wins over a
// concurrent update, so it repeats against the latest revision. When the bucket cannot
// be reached nothing is removed, so the credential does not vanish on this replica only,
// and a file the caller already removed is put back.
func (s *AuthStore) Delete(ctx context.Context, id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return fmt.Errorf("nats store: id is empty")
	}
	path := id
	if !filepath.IsAbs(id) {
		path = filepath.Join(s.authDir, filepath.FromSlash(id))
	}
	relID, err := s.relativeAuthID(path)
	if err != nil {
		return err
	}

	e := s.entry(relID)
	e.mu.Lock()
	defer e.mu.Unlock()
	for attempt := range maxSaveAttempts {
		current, err := s.kv.Get(ctx, relID)
		if err == nil {
			if e.held == nil {
				e.noteStored(current.Revision, current.Value)
			}
			err = s.kv.Delete(ctx, relID, current.Revision)
		} else if errors.Is(err, ErrNotFound) {
			err = nil
		}
		if err == nil {
			s.noteOwnDelete(ctx, relID, e)
			if err := removeSpoolFile(path); err != nil {
				return fmt.Errorf("nats store: delete auth file: %w", err)
			}
			return nil
		}
		if !errors.Is(err, ErrConflict) {
			if latest := e.latest(); latest != nil {
				if _, errStat := os.Stat(path); errors.Is(errStat, fs.ErrNotExist) {
					err = errors.Join(err, writeSpoolFile(path, latest))
				}
			}
			return err
		}
		afterConflict(ctx, attempt)
	}
	return &ConflictError{Bucket: s.kv.bucket, ID: relID}
}

func (s *AuthStore) resolveAuthPath(auth *cliproxyauth.Auth) (string, error) {
	if auth.Attributes != nil {
		if p := strings.TrimSpace(auth.Attributes[cliproxyauth.AttributePath]); p != "" {
			return p, nil
		}
	}
	if fileName := strings.TrimSpace(auth.FileName); fileName != "" {
		if filepath.IsAbs(fileName) {
			return fileName, nil
		}
		return filepath.Join(s.authDir, fileName), nil
	}
	if auth.ID == "" {
		return "", fmt.Errorf("nats store: missing id")
	}
	if filepath.IsAbs(auth.ID) {
		return auth.ID, nil
	}
	return filepath.Join(s.authDir, filepath.FromSlash(auth.ID)), nil
}

// relativeAuthID returns the slash separated credential id for a path inside authDir.
func (s *AuthStore) relativeAuthID(path string) (string, error) {
	if !filepath.IsAbs(path) {
		path = filepath.Join(s.authDir, path)
	}
	rel, err := filepath.Rel(s.authDir, filepath.Clean(path))
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("nats store: path %s outside managed directory", path)
	}
	return filepath.ToSlash(rel), nil
}

// absoluteAuthPath maps a stored id to its file path, refusing ids that would escape authDir.
func (s *AuthStore) absoluteAuthPath(id string) (string, error) {
	path := filepath.Join(s.authDir, filepath.FromSlash(id))
	if _, err := s.relativeAuthID(path); err != nil {
		return "", fmt.Errorf("nats store: invalid auth identifier %s", id)
	}
	return path, nil
}

func writeFileAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func sameJSON(a, b []byte) bool {
	var left, right any
	if json.Unmarshal(a, &left) != nil || json.Unmarshal(b, &right) != nil {
		return false
	}
	return reflect.DeepEqual(left, right)
}

func valueAsString(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case fmt.Stringer:
		return t.String()
	default:
		return ""
	}
}

func labelFor(metadata map[string]any) string {
	for _, key := range []string{"label", "email", "project_id"} {
		if v := strings.TrimSpace(valueAsString(metadata[key])); v != "" {
			return v
		}
	}
	return ""
}

// PutFile stores the bytes of a credential file that something else already
// wrote into the spool. A file equal to the stored value is a no-op, which
// absorbs the watcher echoing this process's own writes. Otherwise the write is
// checked against the last revision seen, and a stale or removed credential is
// reported as a conflict, so a stale local file never replaces newer
// credentials. A save ctx marks as a replacement, such as an upload, always wins.
func (s *AuthStore) PutFile(ctx context.Context, id string, data []byte) error {
	e := s.entry(id)
	e.mu.Lock()
	defer e.mu.Unlock()
	return s.putFile(ctx, id, e, data)
}

// PersistFile stores the credential file as it is in the spool, or removes the
// credential when its file is gone. The file is read under the lock that every change to
// it is made under, so an earlier version is never taken for an edit. An empty file is a
// write in progress, not a wish to delete the credential for every replica.
func (s *AuthStore) PersistFile(ctx context.Context, id string) error {
	path, err := s.absoluteAuthPath(id)
	if err != nil {
		return err
	}
	e := s.entry(id)
	e.mu.Lock()
	defer e.mu.Unlock()
	data, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return s.deleteObserved(ctx, id, e)
	case err != nil:
		return fmt.Errorf("nats store: read auth file: %w", err)
	case len(bytes.TrimSpace(data)) == 0:
		return nil
	}
	return s.putFile(ctx, id, e, data)
}

// noteOwnDelete records a delete this replica made, with the revision it got.
func (s *AuthStore) noteOwnDelete(ctx context.Context, id string, e *authEntry) {
	e.noteDeleted()
	if revision, err := s.kv.deletedAt(ctx, id); err == nil {
		e.floor = max(e.floor, revision)
	}
}

// putFile expects e.mu to be held.
func (s *AuthStore) putFile(ctx context.Context, id string, e *authEntry, data []byte) error {
	replacement := cliproxyauth.IsCredentialReplacement(ctx)
	if e.held != nil && bytes.Equal(e.held.data, data) && !replacement {
		// The watcher noticed the file a held save rendered.
		return s.storeHeld(ctx, id, e)
	}
	// The file holds tokens that were rotated since, or a credential that is gone.
	if !replacement && e.outdates(data) {
		if latest := e.latest(); latest != nil {
			if path, err := s.absoluteAuthPath(id); err == nil {
				if err := writeSpoolFile(path, latest); err != nil {
					return err
				}
			}
		}
		return &ConflictError{Bucket: s.kv.bucket, ID: id}
	}
	if e.held != nil {
		held := e.held.data
		if err := s.storeHeld(ctx, id, e); err != nil {
			e.hold(data)
			return err
		}
		if !replacement && (e.deleted || !sameJSON(e.stored, held)) {
			// The file was made from a credential that lost to a newer one.
			if path, err := s.absoluteAuthPath(id); err == nil && !e.deleted {
				if err := writeSpoolFile(path, e.stored); err != nil {
					return err
				}
			}
			return &ConflictError{Bucket: s.kv.bucket, ID: id}
		}
	}

	for attempt := range maxSaveAttempts {
		expected := e.revision
		current, err := s.kv.Get(ctx, id)
		missing := errors.Is(err, ErrNotFound)
		switch {
		case missing:
			if expected != 0 && !replacement {
				return &ConflictError{Bucket: s.kv.bucket, ID: id}
			}
		case err != nil:
			e.hold(data)
			return err
		case sameJSON(current.Value, data):
			e.noteStored(current.Revision, data)
			return nil
		case current.Revision != expected && !replacement:
			return &ConflictError{Bucket: s.kv.bucket, ID: id}
		}
		rev, err := s.write(ctx, id, data, current.Revision)
		if err == nil {
			e.noteStored(rev, data)
			return nil
		}
		if !errors.Is(err, ErrConflict) {
			e.hold(data)
			return err
		}
		// An upload wins over whatever was written in between.
		if !replacement {
			return err
		}
		afterConflict(ctx, attempt)
	}
	return &ConflictError{Bucket: s.kv.bucket, ID: id}
}

// deleteObserved removes a credential whose file disappeared from the spool,
// but only the revision this store has seen. A credential it never saw, or one
// that changed since, is left alone: the file went missing because a remote
// delete was applied or a remote change has not arrived yet, not because the
// credential should go. It expects e.mu to be held.
func (s *AuthStore) deleteObserved(ctx context.Context, id string, e *authEntry) error {
	if e.revision == 0 {
		return nil
	}
	err := s.kv.Delete(ctx, id, e.revision)
	switch {
	case err == nil:
		s.noteOwnDelete(ctx, id, e)
	case errors.Is(err, ErrConflict):
		// A newer revision won; the watch reports it.
		e.revision = 0
	default:
		return err
	}
	return nil
}
