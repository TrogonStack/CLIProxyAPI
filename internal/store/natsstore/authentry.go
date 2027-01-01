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
	// secrets are those of the latest credential, held or stored, and replaced the ones
	// it had before, so whoever still has those is recognized.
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
	if e.held == nil {
		e.held = &heldAuth{base: e.stored, baseRevision: e.revision}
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
	e.revision, e.stored = revision, value
	e.floor = max(e.floor, revision)
	e.deleted, e.last, e.held = false, nil, nil
	e.useSecrets(secretsOf(value))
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
func sameSecrets(a, b map[string]any) bool { return credentialSecrets(a).agree(credentialSecrets(b)) }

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

// ours reports whether the stored secrets are ones this replica tried to store before,
// so the write landed after all and was not made by somebody else.
func (h *heldAuth) ours(stored []byte) bool {
	current := secretsOf(stored)
	return len(current) > 0 && slices.ContainsFunc(h.attempts, func(tried []byte) bool { return maps.Equal(secretsOf(tried), current) })
}

// merge applies what this replica changed, from the base to the held value, to the one
// stored in the meantime. It reports false when the stored value has to stay as it is,
// because the secrets were changed on both sides and only one of them can win. A grant
// stored by another replica is known to work, so it wins, unless it merely continues the
// account that was replaced here with a different one.
func (h *heldAuth) merge(stored []byte) ([]byte, bool) {
	before, mine, theirs := decodeCredential(h.base), decodeCredential(h.data), decodeCredential(stored)
	ours := h.ours(stored)
	if mine == nil || theirs == nil || before == nil && !ours {
		return nil, false
	}
	theyReplaced := !ours && !sameSecrets(before, theirs)
	if theyReplaced && !sameSecrets(mine, theirs) {
		replacedHere := !sameSecrets(before, mine)
		if replacedHere && !sameIdentity(before, mine) && sameIdentity(before, theirs) {
			return h.data, true
		}
		if replacedHere || !sameIdentity(mine, theirs) {
			return nil, false
		}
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
