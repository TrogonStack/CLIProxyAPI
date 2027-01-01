package natsstore

import (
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
	// secrets are the last ones known to be stored and replaced the ones that were
	// given up, so whoever still holds those is recognized.
	secrets  secrets
	replaced []secrets
	// deleted is set once the credential was seen deleted, and last is the value it had.
	deleted bool
	last    []byte
	// held is the credential an outage kept from being stored, if any.
	held *heldAuth
}

// heldAuth is a rendered credential waiting to be stored, possibly the only copy of
// freshly rotated tokens, together with the stored value it was made from.
type heldAuth struct {
	data         []byte
	base         []byte
	baseRevision uint64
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
	if e.held == nil {
		e.held = &heldAuth{base: e.stored, baseRevision: e.revision}
	}
	e.held.data = data
}

func (e *authEntry) noteStored(revision uint64, value []byte) {
	e.revision, e.stored = revision, value
	e.floor = max(e.floor, revision)
	e.deleted, e.last, e.held = false, nil, nil
	stored := secretsOf(value)
	if len(stored) == 0 || maps.Equal(stored, e.secrets) {
		return
	}
	e.replaced = slices.DeleteFunc(e.replaced, func(old secrets) bool { return maps.Equal(old, stored) })
	e.noteReplaced(e.secrets)
	e.secrets = stored
}

func (e *authEntry) noteDeleted() {
	if latest := e.latest(); latest != nil {
		e.last = latest
		e.noteReplaced(secretsOf(latest))
	}
	e.revision, e.stored, e.held, e.deleted = 0, nil, nil, true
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

// sameSecrets reports whether two credentials do not contradict each other's secrets.
func sameSecrets(a, b map[string]any) bool {
	mine, theirs := credentialSecrets(a), credentialSecrets(b)
	for key, value := range mine {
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
	return !sameSecrets(from.Metadata, stored) && !sameSecrets(auth.Metadata, stored)
}

// mergeHeld applies what this replica changed, from base to held, to the value another
// one stored in the meantime. It reports false when both changed the secrets: the stored
// ones then win, since only one of two sign-ins can.
func mergeHeld(base, held, stored []byte) ([]byte, bool) {
	before, mine, theirs := decodeCredential(base), decodeCredential(held), decodeCredential(stored)
	if before == nil || mine == nil || theirs == nil {
		return nil, false
	}
	theyReplaced := !sameSecrets(before, theirs)
	if theyReplaced && !sameSecrets(mine, theirs) && (!sameSecrets(before, mine) || !sameIdentity(mine, theirs)) {
		return nil, false
	}
	isSecret := func(key string) bool { return isCredentialKey(key) || cliproxyauth.IsAuthTokenPayloadKey(key) }
	for key, value := range mine {
		if !reflect.DeepEqual(before[key], value) && !(theyReplaced && isSecret(key)) {
			theirs[key] = value
		}
	}
	for key := range before {
		if _, kept := mine[key]; !kept && !(theyReplaced && isSecret(key)) {
			delete(theirs, key)
		}
	}
	merged, err := json.Marshal(theirs)
	return merged, err == nil
}
