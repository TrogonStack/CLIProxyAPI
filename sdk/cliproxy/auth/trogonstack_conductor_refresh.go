package auth

import (
	"context"
	"sync"
)

// trackAutoRefreshLocked counts a background refresh that StopAutoRefreshContext
// waits for, until the returned function is called. It expects m.mu to be held.
func (m *Manager) trackAutoRefreshLocked() func() {
	m.autoRefreshInFlight++
	if m.autoRefreshIdleCh == nil {
		m.autoRefreshIdleCh = make(chan struct{})
	}
	var once sync.Once
	return func() { once.Do(m.finishAutoRefreshInFlight) }
}

// guardSharedRefresh prepares a refresh of a credential other replicas share: ctx
// carries the journal that guards the grant, and release gives back the lease, if
// one was taken. held is true when another replica is refreshing the credential and
// the caller can leave it to that replica.
func (m *Manager) guardSharedRefresh(ctx context.Context, store Store, auth *Auth, exec ProviderExecutor, viaPlugin bool, failedAccessToken string) (guarded context.Context, release func(), held bool, err error) {
	// A plugin refresh sends the grant itself, so no journal can guard it.
	if !viaPlugin {
		if ctx, err = bindRefreshJournal(ctx, store, auth, exec); err != nil {
			return nil, noRelease, false, err
		}
	}
	// A request that needs a usable token now refreshes even when another
	// replica holds the lease; the grant is reusable, so it only costs a call.
	needed := isForceRefreshContext(ctx) || failedAccessToken != "" || !isBackgroundRefreshContext(ctx)
	release, held = acquireRefreshLease(ctx, store, auth, exec, needed)
	if _, shared := store.(SharedRefreshJournal); shared && !held {
		// A shutdown between the provider's answer and the save would lose the
		// new grant, so it waits for refreshes requests started too.
		m.mu.Lock()
		tracked := m.trackAutoRefreshLocked()
		m.mu.Unlock()
		releaseLease := release
		release = func() { releaseLease(); tracked() }
	}
	return ctx, release, held, nil
}
