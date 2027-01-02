package auth

import (
	"context"
	"sync"
	"time"

	baseauth "github.com/router-for-me/CLIProxyAPI/v8/internal/auth"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/codex"
)

// unsentRefreshPause is the first pause before an unsent refresh is repeated, and
// unsentRefreshPauseMax the longest. That one stays short, since the credential is out of
// use until then and an attempt costs the provider nothing. It is given up after
// unsentRefreshLimit.
var unsentRefreshPause = 2 * time.Second

const (
	unsentRefreshPauseMax = 4 * time.Second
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
	// A newer token has to be refreshed on its own, whatever still waits for an older one.
	key := id + "\x00" + failedAccessToken
	_, retrying := m.refreshRetrying[key]
	if _, shared := m.store.(SharedRefreshJournal); !shared || retrying || m.refreshCancel == nil {
		return
	}
	if m.refreshRetrying == nil {
		m.refreshRetrying = make(map[string]struct{})
	}
	m.refreshRetrying[key] = struct{}{}
	go func() {
		defer func() {
			m.mu.Lock()
			delete(m.refreshRetrying, key)
			m.mu.Unlock()
		}()
		started := time.Now()
		for pause := unsentRefreshPause; time.Since(started) < unsentRefreshLimit; pause = min(pause*2, unsentRefreshPauseMax) {
			time.Sleep(pause)
			if !m.repeatRefresh(id, failedAccessToken) {
				return
			}
		}
	}()
}

// repeatRefresh refreshes a credential that still has the rejected token, and reports
// whether that has to be tried again. A shutdown either prevents the refresh or waits
// for it, since the store must outlive a grant that was exchanged.
func (m *Manager) repeatRefresh(id, failedAccessToken string) bool {
	m.mu.Lock()
	current := m.auths[id]
	if m.refreshCancel == nil || current == nil || current.Disabled || !authMatchesTokenPartition(current, failedAccessToken) {
		m.mu.Unlock()
		return false
	}
	done := m.trackAutoRefreshLocked()
	m.mu.Unlock()
	defer done()
	_, err := m.refreshUsable(context.Background(), id, failedAccessToken)
	return codex.IsRefreshPreSendError(err)
}

// sharedRefresh is a refresh other callers wait for. unsent is set before done is closed.
type sharedRefresh struct {
	done   chan struct{}
	unsent error
}

// refreshUsable refreshes a credential that is needed right away. Callers waiting for the
// same refresh share a failure to send it: the journal is out of reach for all of them, and
// finding that out again takes each a timeout, one after another.
func (m *Manager) refreshUsable(ctx context.Context, id, failedAccessToken string) (*Auth, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var key string
	mine := &sharedRefresh{done: make(chan struct{})}
	for {
		m.mu.Lock()
		// The credential may be replaced meanwhile, and a new grant is refreshed on its own.
		key = id + "\x00" + failedAccessToken + "\x00" + activeGrant(m.auths[id])
		running := m.refreshShared[key]
		if running == nil {
			if m.refreshShared == nil {
				m.refreshShared = make(map[string]*sharedRefresh)
			}
			m.refreshShared[key] = mine
			m.mu.Unlock()
			break
		}
		m.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-running.done:
		}
		if running.unsent != nil {
			return nil, running.unsent
		}
	}
	defer func() {
		m.mu.Lock()
		delete(m.refreshShared, key)
		m.mu.Unlock()
		close(mine.done)
	}()
	refreshed, err := m.refreshUntilUsable(ctx, id, failedAccessToken)
	// A caller that left fails without the journal being at fault.
	if codex.IsRefreshPreSendError(err) && ctx.Err() == nil {
		mine.unsent = err
	}
	return refreshed, err
}

// refreshUntilUsable refreshes a credential, twice if it has to. The refresh may
// find a grant that somebody else obtained and never used, with an access token that has
// expired since. That grant is stored by then, and refreshed again to get a usable token.
func (m *Manager) refreshUntilUsable(ctx context.Context, id, failedAccessToken string) (*Auth, error) {
	m.mu.RLock()
	before := activeGrant(m.auths[id])
	m.mu.RUnlock()
	refreshed, err := m.refreshAuthForRequest(ctx, id, failedAccessToken)
	if err != nil || refreshed == nil {
		return refreshed, err
	}
	// Without a new grant nothing was recovered, and the old expiry may just be left over.
	if grant := activeGrant(refreshed); grant == "" || grant == before {
		return refreshed, nil
	}
	token := authAccessToken(refreshed)
	expiry, known := refreshed.AccessTokenExpirationTime()
	if token == "" || token == failedAccessToken || !known || expiry.IsZero() || expiry.After(time.Now()) {
		return refreshed, nil
	}
	again, err := m.refreshAuthForRequest(ctx, id, token)
	// A caller repeating the refresh would look for the token that is gone by now.
	m.retryUnsentRefresh(id, token, err)
	return again, err
}

// activeGrant returns the refresh token that renews the access token in use.
func activeGrant(auth *Auth) string {
	if auth == nil {
		return ""
	}
	if IsCodexUseSIWC(auth) {
		return authSIWCTokenField(auth, "refresh_token")
	}
	return authRefreshToken(auth)
}
