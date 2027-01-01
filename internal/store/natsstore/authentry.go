package natsstore

import (
	"bytes"
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"strings"
	"sync"

	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// maxReplacedSecrets bounds the replaced secrets remembered per credential. A replica
// reloads within seconds of a rotation, so only recent ones matter.
const maxReplacedSecrets = 16

// authEntry is what this replica knows about one stored credential. Its lock is held
// across requests to the bucket, which serializes the changes to one credential and
// keeps a slow one from holding up the others.
type authEntry struct {
	mu sync.Mutex
	// revision is the revision last read or written, the expectation a later save is
	// checked against, and stored its value. Both are empty for a missing credential.
	revision uint64
	stored   []byte
	// floor is the highest revision seen from any source, including deletes. A
	// watched change at or below it is stale or an echo.
	floor uint64
	// secrets are those of the latest credential, held or stored, and replaced the ones
	// it had before, so whoever still has those is recognized.
	secrets  secrets
	replaced []secrets
	// deleted is set once the credential was seen deleted, and last is the value it had.
	deleted bool
	last    []byte
	// removed are the fields that were stored once and are gone from the stored value.
	removed map[string]struct{}
	// held is the credential an outage kept from being stored, if any.
	held *heldAuth
	// outdatedFile is what the spool file still holds when replacing it failed.
	outdatedFile []byte
	// changes are the watched changes waiting for the entry to be free.
	changes changeQueue
}

// heldAuth is a rendered credential waiting to be stored, possibly the only copy of
// freshly rotated tokens, together with the stored value it was made from.
type heldAuth struct {
	data         []byte
	base         []byte
	baseRevision uint64
	// attempts are the values held before data. Each may have been stored without this
	// replica learning about it.
	attempts [][]byte
}

func (s *AuthStore) entry(id string) *authEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.entries[id]
	if e == nil {
		e = &authEntry{}
		s.entries[id] = e
	}
	return e
}

func (s *AuthStore) withEntry(id string, do func(*authEntry)) {
	e := s.entry(id)
	e.mu.Lock()
	defer e.mu.Unlock()
	do(e)
}

func (s *AuthStore) knownIDs() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Collect(maps.Keys(s.entries))
}

// The methods below expect e.mu to be held.

// latest is the credential a save has to build on: the held one, or the stored one.
func (e *authEntry) latest() []byte {
	if e.held != nil {
		return e.held.data
	}
	return e.stored
}

// hold keeps data until the bucket can be reached. Holding again replaces the data but
// not what it is compared with, which stays the last value known to be stored.
func (e *authEntry) hold(data []byte) {
	e.holdFrom(data, e.stored, e.revision)
}

// holdFrom is hold for data made from another value than the stored one.
func (e *authEntry) holdFrom(data, base []byte, baseRevision uint64) {
	if e.held == nil {
		e.held = &heldAuth{base: base, baseRevision: baseRevision}
	} else {
		e.held.attempts = append(e.held.attempts, e.held.data)
		if extra := len(e.held.attempts) - maxReplacedSecrets; extra > 0 {
			e.held.attempts = slices.Delete(e.held.attempts, 0, extra)
		}
	}
	e.held.data = data
	e.useSecrets(secretsOf(data))
}

func (e *authEntry) noteStored(revision uint64, value []byte) {
	if !bytes.Equal(e.stored, value) {
		e.noteRemoved(value)
	}
	e.revision, e.stored = revision, value
	e.floor = max(e.floor, revision)
	e.deleted, e.last, e.held = false, nil, nil
	e.useSecrets(secretsOf(value))
}

func (e *authEntry) noteRemoved(value []byte) {
	before, now := decodeCredential(e.stored), decodeCredential(value)
	for key := range now {
		delete(e.removed, key)
	}
	for key := range before {
		if _, kept := now[key]; !kept {
			if e.removed == nil {
				e.removed = make(map[string]struct{})
			}
			e.removed[key] = struct{}{}
		}
	}
}

// useSecrets makes these the current secrets and the ones before them replaced.
func (e *authEntry) useSecrets(current secrets) {
	if len(current) == 0 || maps.Equal(current, e.secrets) {
		return
	}
	e.replaced = slices.DeleteFunc(e.replaced, func(old secrets) bool { return maps.Equal(old, current) })
	e.noteReplaced(e.secrets)
	e.secrets = current
}

func (e *authEntry) noteDeleted() {
	if latest := e.latest(); latest != nil {
		e.last = latest
		e.noteReplaced(secretsOf(latest))
	}
	e.revision, e.stored, e.held, e.removed, e.deleted = 0, nil, nil, nil, true
}

func (e *authEntry) noteReplaced(old secrets) {
	if len(old) == 0 || slices.ContainsFunc(e.replaced, func(known secrets) bool { return maps.Equal(known, old) }) {
		return
	}
	e.replaced = append(e.replaced, old)
	if extra := len(e.replaced) - maxReplacedSecrets; extra > 0 {
		e.replaced = slices.Delete(e.replaced, 0, extra)
	}
}

// gaveUp reports whether these secrets are ones this credential had before.
func (e *authEntry) gaveUp(held secrets) bool {
	if !e.deleted && held.matches(e.secrets) {
		return false
	}
	return slices.ContainsFunc(e.replaced, held.matches)
}

// outdates reports whether the file holds what this replica knows to be gone: secrets
// that were replaced, or the credential as it was when it was deleted. Anything else
// under the name of a deleted credential is a new one.
func (e *authEntry) outdates(file []byte) bool {
	return e.gaveUp(secretsOf(file)) || e.deleted && e.last != nil && sameJSON(e.last, file)
}

// credentialKeys hold the secrets of a credential. Some nest them in an object.
var credentialKeys = []string{"access_token", "refresh_token", "token", "siwc", "dca_token", "api_key", "cookie"}

func isCredentialKey(key string) bool { return slices.Contains(credentialKeys, key) }

func decodeCredential(data []byte) map[string]any {
	var metadata map[string]any
	if json.Unmarshal(data, &metadata) != nil {
		return nil
	}
	return metadata
}

// secrets are the secrets of a credential by name.
type secrets map[string]string

// matches reports whether both have a secret in common and agree on all they share. What
// only one of them shows proves nothing, since a plugin may keep a secret in its file
// and out of the metadata.
func (s secrets) matches(other secrets) bool {
	shared := false
	for key, value := range s {
		if theirs, ok := other[key]; ok {
			if theirs != value {
				return false
			}
			shared = true
		}
	}
	return shared
}

func secretsOf(data []byte) secrets { return credentialSecrets(decodeCredential(data)) }

func credentialSecrets(metadata map[string]any) secrets {
	found := make(secrets)
	for _, key := range credentialKeys {
		switch value := metadata[key].(type) {
		case string:
			if value = strings.TrimSpace(value); value != "" {
				found[key] = value
			}
		case map[string]any:
			for _, nested := range []string{"access_token", "refresh_token"} {
				if text, _ := value[nested].(string); strings.TrimSpace(text) != "" {
					found[key+"."+nested] = strings.TrimSpace(text)
				}
			}
		}
	}
	return found
}

// agree reports whether two credentials do not contradict each other's secrets.
func (s secrets) agree(theirs secrets) bool {
	for key, value := range s {
		if other, ok := theirs[key]; ok && other != value {
			return false
		}
	}
	return true
}

// sameIdentity reports whether two credentials can belong to the same account.
func sameIdentity(a, b map[string]any) bool {
	for _, key := range []string{"type", "email", "account_id", "account_uuid", "sub", "project_id", "client_id"} {
		mine, _ := a[key].(string)
		theirs, _ := b[key].(string)
		if mine != "" && theirs != "" && !strings.EqualFold(mine, theirs) {
			return false
		}
	}
	return true
}

// refreshedFromOther reports whether auth is the result of refreshing credentials other
// than the known ones, which someone must have stored while the refresh ran.
func refreshedFromOther(from, auth *cliproxyauth.Auth, known []byte) bool {
	stored := decodeCredential(known)
	if from == nil || stored == nil {
		return false
	}
	current := credentialSecrets(stored)
	return !authSecrets(from).agree(current) && !authSecrets(auth).agree(current)
}

// grants splits secrets into the ones that rotate together. The grant codex nests under
// siwc is rotated on its own.
func (s secrets) grants() (outer, nested secrets) {
	outer, nested = make(secrets), make(secrets)
	for key, value := range s {
		if strings.HasPrefix(key, nestedGrant) {
			nested[key] = value
		} else {
			outer[key] = value
		}
	}
	return outer, nested
}

const nestedGrant = "siwc"

// isSecretField reports whether a field belongs to a grant rather than to the settings
// of a credential.
func isSecretField(key string) bool {
	return isCredentialKey(key) || cliproxyauth.IsAuthTokenPayloadKey(key)
}

// grantChange tells who replaced one grant since the held credential was made.
type grantChange struct{ here, there, conflict bool }

func (h *heldAuth) grantChange(stored secrets, grant func(secrets) secrets) grantChange {
	before, mine, theirs := grant(secretsOf(h.base)), grant(secretsOf(h.data)), grant(stored)
	// A grant this replica tried to store before landed after all and is not somebody else's.
	ours := len(theirs) > 0 && slices.ContainsFunc(h.attempts, func(tried []byte) bool {
		return maps.Equal(grant(secretsOf(tried)), theirs)
	})
	removed := len(before) > 0 && len(theirs) == 0
	change := grantChange{here: !before.agree(mine), there: removed || !ours && !before.agree(theirs)}
	change.conflict = change.here && change.there && !mine.agree(theirs)
	return change
}

// merge applies what this replica changed, from the base to the held value, to the one
// stored in the meantime. It reports false when the stored value has to stay as it is,
// because it belongs to another account or nothing tells what was changed. A grant stored by another
// replica is known to work, so it wins, unless it merely continues the account that was
// replaced here with a different one.
func (h *heldAuth) merge(stored []byte) ([]byte, bool) {
	before, mine, theirs := decodeCredential(h.base), decodeCredential(h.data), decodeCredential(stored)
	if mine == nil || theirs == nil {
		return nil, false
	}
	current := secretsOf(stored)
	outer := h.grantChange(current, func(s secrets) secrets { outer, _ := s.grants(); return outer })
	nested := h.grantChange(current, func(s secrets) secrets { _, nested := s.grants(); return nested })
	triedBefore := func(tried []byte) bool { return len(current) > 0 && maps.Equal(secretsOf(tried), current) }
	if before == nil && !slices.ContainsFunc(h.attempts, triedBefore) {
		return nil, false
	}
	if (outer.conflict || nested.conflict) && !sameIdentity(before, mine) && sameIdentity(before, theirs) {
		return h.data, true
	}
	if (outer.there || nested.there) && !sameIdentity(mine, theirs) {
		return nil, false
	}
	// The stored grant stays where somebody else replaced it.
	stays := func(key string) bool {
		if key == nestedGrant {
			return nested.there
		}
		return outer.there && (isSecretField(key) || strings.Contains(strings.ToLower(key), "expir"))
	}
	for key, value := range mine {
		if !reflect.DeepEqual(before[key], value) && !stays(key) {
			theirs[key] = value
		}
	}
	for key := range before {
		if _, kept := mine[key]; !kept && !stays(key) {
			delete(theirs, key)
		}
	}
	merged, err := json.Marshal(theirs)
	return merged, err == nil
}

// authSecrets returns the secrets a save of auth would write. The metadata goes over
// what the storage object holds, as it does when the file is rendered.
func authSecrets(auth *cliproxyauth.Auth) secrets {
	found := make(secrets)
	if auth.Storage != nil {
		if raw, err := json.Marshal(auth.Storage); err == nil {
			found = secretsOf(raw)
		}
	}
	maps.Copy(found, credentialSecrets(auth.Metadata))
	return found
}
