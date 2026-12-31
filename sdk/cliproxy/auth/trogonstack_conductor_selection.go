package auth

import (
	sdkaccess "github.com/router-for-me/CLIProxyAPI/v8/sdk/access"
)

// AllowedAuthIDs resolves client-key credential references (credential IDs or file names)
// to the IDs of the credentials currently registered. The result is never nil.
func (m *Manager) AllowedAuthIDs(refs []string) map[string]struct{} {
	return m.AllowedAuthIDsFor(refs, nil)
}

// AllowedAuthIDsFor is AllowedAuthIDs for a restriction that also carries an account
// email binding. The result is never nil.
func (m *Manager) AllowedAuthIDsFor(refs []string, emails *sdkaccess.EmailBinding) map[string]struct{} {
	set := newAuthRefSet(refs, emails)
	ids := make(map[string]struct{})
	if m == nil || set == nil || (len(set.exact) == 0 && set.emails == nil) {
		return ids
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for id, auth := range m.auths {
		if set.matches(auth) {
			ids[id] = struct{}{}
		}
	}
	return ids
}
