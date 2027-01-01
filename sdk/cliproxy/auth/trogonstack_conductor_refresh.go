package auth

import (
	"context"
	"sync"
	"time"

	baseauth "github.com/router-for-me/CLIProxyAPI/v8/internal/auth"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/codex"
)

// unsentRefreshPause is the first pause before an unsent refresh is repeated, and
// unsentRefreshPauseMax the longest. It is given up after unsentRefreshLimit.
var unsentRefreshPause = 2 * time.Second

const (
	unsentRefreshPauseMax = 30 * time.Second
	unsentRefreshLimit    = 30 * time.Minute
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

// unsentRefreshError is a refresh of a shared credential that failed before anything
// was sent. It counts as deferred, since it says nothing about the credential.
type unsentRefreshError struct{ cause error }

func (e *unsentRefreshError) Error() string { return e.cause.Error() }

func (e *unsentRefreshError) Unwrap() []error {
	return []error{baseauth.ErrRefreshDeferred, &codex.RefreshPreSendError{Stage: "shared"}}
}

// deferUnsentRefresh keeps an unreachable shared journal from being recorded as a
// failure of the credential, which would outlast the outage.
func deferUnsentRefresh(store Store, err error) error {
	if _, shared := store.(SharedRefreshJournal); !shared || !codex.IsRefreshPreSendError(err) {
		return err
	}
	return &unsentRefreshError{cause: err}
}

// retryUnsentRefresh repeats a refresh in the background that failed before anything was
// sent, as it does while the shared journal cannot be reached. The rejected access token
// keeps the credential out of use for a long time otherwise, although a refresh would
// work again as soon as the journal is back.
func (m *Manager) retryUnsentRefresh(id, failedAccessToken string, err error) {
	if failedAccessToken == "" || !codex.IsRefreshPreSendError(err) {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	_, retrying := m.refreshRetrying[id]
	if _, shared := m.store.(SharedRefreshJournal); !shared || retrying || m.refreshCancel == nil {
		return
	}
	if m.refreshRetrying == nil {
		m.refreshRetrying = make(map[string]struct{})
	}
	m.refreshRetrying[id] = struct{}{}
	go func() {
		defer func() {
			m.mu.Lock()
			delete(m.refreshRetrying, id)
			m.mu.Unlock()
		}()
		started := time.Now()
		for pause := unsentRefreshPause; time.Since(started) < unsentRefreshLimit; pause = min(pause*2, unsentRefreshPauseMax) {
			time.Sleep(pause)
			m.mu.RLock()
			current, stopped := m.auths[id].Clone(), m.refreshCancel == nil
			m.mu.RUnlock()
			if stopped || current == nil || current.Disabled || !authMatchesTokenPartition(current, failedAccessToken) {
				return
			}
			if _, err := m.refreshAuthForRequest(context.Background(), id, failedAccessToken); !codex.IsRefreshPreSendError(err) {
				return
			}
		}
	}()
}
