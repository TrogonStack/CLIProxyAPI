package auth

import (
	"context"
	"fmt"
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/codex"
)

// GrantPolicy says how a provider's refresh grants must be guarded against two
// replicas sending the same grant.
type GrantPolicy int

const (
	// RefreshSingleUse is for grants that rotate or whose behavior is unknown: the
	// grant is claimed in the journal before it is sent and the claim never
	// expires. It is the zero value, so a provider that declares nothing fails safe.
	RefreshSingleUse GrantPolicy = iota
	// RefreshNone is for grants that stay valid after use, so sending one twice is harmless.
	RefreshNone
	// RefreshLease is for grants that stay valid after use but where a refresh is
	// worth doing once: the replica that refreshes holds a short lease, and
	// replicas that find it held leave the refresh to the holder.
	RefreshLease
)

// GrantPolicyProvider is implemented by executors whose grants are not single-use.
type GrantPolicyProvider interface {
	GrantPolicy() GrantPolicy
}

// GrantPolicyOf returns the policy the executor declares, RefreshSingleUse when it declares none.
func GrantPolicyOf(exec ProviderExecutor) GrantPolicy {
	if declared, ok := exec.(GrantPolicyProvider); ok {
		return declared.GrantPolicy()
	}
	return RefreshSingleUse
}

// SharedRefreshJournal is implemented by a store whose refresh journal is shared
// by every replica using it. Such a journal guards every single-use provider.
// A store without it keeps guarding only Codex, the one provider that had a
// journal before the stores shared one.
type SharedRefreshJournal interface {
	codex.RefreshJournal
	SharesRefreshJournal() bool
}

// bindRefreshJournal prepares ctx for a refresh of auth: it carries the journal
// that guards the grant, when one does, and the tokens the refresh replaces.
func bindRefreshJournal(ctx context.Context, store Store, auth *Auth, exec ProviderExecutor) (context.Context, error) {
	journal, err := refreshJournalFor(store, auth, exec)
	if err != nil {
		return nil, fmt.Errorf("resolve credential refresh journal: %w", err)
	}
	if journal == nil {
		return ctx, nil
	}
	expiry, _ := auth.AccessTokenExpirationTime()
	ctx = codex.WithRefreshBaseline(ctx, codex.RefreshBaseline{AccessToken: authAccessToken(auth), Expiry: expiry})
	return codex.WithRefreshJournal(ctx, journal), nil
}

// BindRefreshJournal prepares ctx for a refresh of auth made outside the
// manager, so it claims the grant like every refresh the manager makes.
func (m *Manager) BindRefreshJournal(ctx context.Context, auth *Auth) (context.Context, error) {
	if m == nil || auth == nil {
		return ctx, nil
	}
	m.mu.RLock()
	store := m.store
	exec, _ := m.executorLocked(executorKeyFromAuth(auth))
	m.mu.RUnlock()
	return bindRefreshJournal(ctx, store, auth, exec)
}

// refreshJournalFor picks the journal bound to a refresh of auth, nil for none.
func refreshJournalFor(store Store, auth *Auth, exec ProviderExecutor) (codex.RefreshJournal, error) {
	if GrantPolicyOf(exec) != RefreshSingleUse {
		return nil, nil
	}
	if shared, ok := store.(SharedRefreshJournal); ok && shared.SharesRefreshJournal() {
		return shared, nil
	}
	if !strings.EqualFold(strings.TrimSpace(auth.Provider), "codex") {
		return nil, nil
	}
	if resolver, ok := store.(interface {
		RefreshJournalFor(*Auth) (codex.RefreshJournal, error)
	}); ok {
		return resolver.RefreshJournalFor(auth)
	}
	if journal, ok := store.(codex.RefreshJournal); ok {
		return journal, nil
	}
	return nil, nil
}
