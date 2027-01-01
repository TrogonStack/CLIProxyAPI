package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/codex"
)

type savingSharedStore struct{ sharedJournalStore }

func (savingSharedStore) Save(context.Context, *Auth) (string, error) { return "", nil }

// unsentRefreshExecutor fails its first refreshes before anything is sent.
type unsentRefreshExecutor struct {
	countingRefreshExecutor
	failures atomic.Int32
}

func (e *unsentRefreshExecutor) Refresh(_ context.Context, auth *Auth) (*Auth, error) {
	if e.failures.Add(-1) >= 0 {
		return nil, &codex.RefreshPreSendError{Stage: "claim", Cause: errors.New("journal unreachable")}
	}
	refreshed := auth.Clone()
	refreshed.Metadata["access_token"] = "new"
	return refreshed, nil
}

// A token rejected while the journal is away must not keep the credential out of use
// long after the journal is back.
func TestRefreshBlockedByAnOutageIsRepeated(t *testing.T) {
	pause := unsentRefreshPause
	unsentRefreshPause = 10 * time.Millisecond
	t.Cleanup(func() { unsentRefreshPause = pause })
	ctx := context.Background()
	manager := NewManager(savingSharedStore{sharedJournalStore{RefreshJournal: codex.NewMemoryRefreshJournal()}}, nil, nil)
	exec := &unsentRefreshExecutor{countingRefreshExecutor: countingRefreshExecutor{id: "single-use"}}
	exec.failures.Store(3)
	manager.RegisterExecutor(exec)
	registered, err := manager.Register(ctx, &Auth{ID: "a", Provider: "single-use", Status: StatusActive, Metadata: map[string]any{"access_token": "old", "refresh_token": "grant"}})
	if err != nil {
		t.Fatal(err)
	}
	manager.StartAutoRefresh(ctx, time.Hour)
	// A token this one replaced is still waiting for its turn.
	manager.mu.Lock()
	manager.refreshRetrying = map[string]struct{}{"a\x00older": {}}
	manager.mu.Unlock()
	t.Cleanup(manager.StopAutoRefresh)

	rejected := &Error{Code: "unauthorized", Message: "unauthorized", HTTPStatus: http.StatusUnauthorized}
	if _, ok, err := manager.refreshAfterUnauthorizedForRequest(ctx, registered, rejected, false); ok || err != nil {
		t.Fatalf("refresh during the outage = %v, %v", ok, err)
	}
	manager.MarkResult(ctx, Result{AuthID: "a", Provider: "single-use", Model: "m", Error: rejected})
	if blocked, _ := manager.GetByID("a"); !blocked.Unavailable && len(blocked.ModelStates) == 0 {
		t.Fatal("the rejected token did not block the credential")
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		current, _ := manager.GetByID("a")
		usable := !current.Unavailable
		for _, state := range current.ModelStates {
			usable = usable && !state.Unavailable
		}
		if authAccessToken(current) == "new" && usable {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the credential is still out of use: token %s, unavailable %v until %v, %v, model %+v", authAccessToken(current), current.Unavailable, current.NextRetryAfter, current.LastError, current.ModelStates["m"])
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestUnsentRefreshIsNotRepeatedAfterShutdown(t *testing.T) {
	ctx := context.Background()
	manager := NewManager(savingSharedStore{sharedJournalStore{RefreshJournal: codex.NewMemoryRefreshJournal()}}, nil, nil)
	exec := &countingRefreshExecutor{id: "single-use"}
	manager.RegisterExecutor(exec)
	if _, err := manager.Register(ctx, &Auth{ID: "a", Provider: "single-use", Status: StatusActive, Metadata: map[string]any{"access_token": "old", "refresh_token": "grant"}}); err != nil {
		t.Fatal(err)
	}
	manager.StartAutoRefresh(ctx, time.Hour)
	if err := manager.StopAutoRefreshContext(ctx); err != nil {
		t.Fatal(err)
	}
	if manager.repeatRefresh("a", "old") || exec.refreshCalls.Load() != 0 {
		t.Fatal("a refresh started after the shutdown")
	}
}

// recoveringExecutor first finds a grant obtained earlier, whose access token has expired.
type recoveringExecutor struct{ countingRefreshExecutor }

func (e *recoveringExecutor) Refresh(_ context.Context, auth *Auth) (*Auth, error) {
	refreshed := auth.Clone()
	if e.refreshCalls.Add(1) == 1 {
		refreshed.Metadata["access_token"], refreshed.Metadata["refresh_token"] = "recovered", "unspent"
		refreshed.Metadata["expired"] = time.Now().Add(-time.Hour).Format(time.RFC3339)
		return refreshed, nil
	}
	if auth.Metadata["refresh_token"] != "unspent" {
		return nil, errors.New("the recovered grant was not stored")
	}
	refreshed.Metadata["access_token"], refreshed.Metadata["refresh_token"] = "new", "next"
	refreshed.Metadata["expired"] = time.Now().Add(time.Hour).Format(time.RFC3339)
	return refreshed, nil
}

func TestRecoveredGrantIsRefreshedBeforeItIsUsed(t *testing.T) {
	rejected := &Error{Code: "unauthorized", Message: "unauthorized", HTTPStatus: http.StatusUnauthorized}
	for name, refresh := range map[string]func(context.Context, *Manager, *Auth) error{
		"rejected token": func(ctx context.Context, m *Manager, auth *Auth) error {
			if _, ok, err := m.refreshAfterUnauthorizedForRequest(ctx, auth, rejected, false); err != nil || !ok {
				return fmt.Errorf("refreshed %v, %w", ok, err)
			}
			return nil
		},
		"asked by the operator": func(ctx context.Context, m *Manager, _ *Auth) error {
			_, err := m.ForceRefreshAuth(ctx, "a")
			return err
		},
		"repeated after an outage": func(ctx context.Context, m *Manager, _ *Auth) error {
			m.StartAutoRefresh(ctx, time.Hour)
			if m.repeatRefresh("a", "old") {
				return errors.New("asked to be repeated")
			}
			return nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			manager := NewManager(savingSharedStore{sharedJournalStore{RefreshJournal: codex.NewMemoryRefreshJournal()}}, nil, nil)
			t.Cleanup(manager.StopAutoRefresh)
			exec := &recoveringExecutor{countingRefreshExecutor{id: "single-use"}}
			manager.RegisterExecutor(exec)
			registered, err := manager.Register(ctx, &Auth{ID: "a", Provider: "single-use", Status: StatusActive, Metadata: map[string]any{"access_token": "old", "refresh_token": "grant", "expired": time.Now().Add(24 * time.Hour).Format(time.RFC3339)}})
			if err != nil {
				t.Fatal(err)
			}
			if err := refresh(ctx, manager, registered); err != nil {
				t.Fatal(err)
			}
			if got, _ := manager.GetByID("a"); authAccessToken(got) != "new" || exec.refreshCalls.Load() != 2 {
				t.Fatalf("token %s after %d refreshes, want a usable one after 2", authAccessToken(got), exec.refreshCalls.Load())
			}
		})
	}
}

// waitingExecutor takes a while to find out that the journal cannot be reached.
type waitingExecutor struct{ countingRefreshExecutor }

func (e *waitingExecutor) Refresh(ctx context.Context, _ *Auth) (*Auth, error) {
	e.refreshCalls.Add(1)
	select {
	case <-ctx.Done():
		return nil, &codex.RefreshPreSendError{Stage: "claim", Cause: ctx.Err()}
	case <-time.After(5 * time.Second):
		return nil, &codex.RefreshPreSendError{Stage: "claim", Cause: errors.New("journal unreachable")}
	}
}

// Requests for one credential refresh it one at a time. During an outage the last one
// must not wait as often as there are requests before it.
func TestConcurrentRequestsShareAnUnsentRefresh(t *testing.T) {
	rejected := &Error{Code: "unauthorized", Message: "unauthorized", HTTPStatus: http.StatusUnauthorized}
	for name, firstLeaves := range map[string]bool{"all stay": false, "the first client leaves": true} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx := t.Context()
				manager := NewManager(savingSharedStore{sharedJournalStore{RefreshJournal: codex.NewMemoryRefreshJournal()}}, nil, nil)
				exec := &waitingExecutor{countingRefreshExecutor{id: "single-use"}}
				manager.RegisterExecutor(exec)
				registered, err := manager.Register(ctx, &Auth{ID: "a", Provider: "single-use", Status: StatusActive, Metadata: map[string]any{"access_token": "old", "refresh_token": "grant"}})
				if err != nil {
					t.Fatal(err)
				}
				firstCtx, leave := context.WithCancel(ctx)
				defer leave()
				started := time.Now()
				var requests sync.WaitGroup
				request := func(ctx context.Context) {
					requests.Go(func() {
						if _, ok, err := manager.refreshAfterUnauthorizedForRequest(ctx, registered, rejected, false); ok || err != nil {
							t.Errorf("refresh during the outage = %v, %v", ok, err)
						}
					})
				}
				request(firstCtx)
				synctest.Wait()
				for range 8 {
					request(ctx)
				}
				synctest.Wait()
				want := int32(1)
				if firstLeaves {
					// Its failure says nothing about the journal, so the others look for themselves.
					want = 2
					leave()
				}
				requests.Wait()
				if took := time.Since(started); took > 6*time.Second || exec.refreshCalls.Load() != want {
					t.Fatalf("9 requests took %v and %d refreshes, want %d", took, exec.refreshCalls.Load(), want)
				}
			})
		})
	}
}

// However long the journal was away, the credential must be back soon after it.
func TestRefreshIsRepeatedSoonAfterALongOutage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		manager := NewManager(savingSharedStore{sharedJournalStore{RefreshJournal: codex.NewMemoryRefreshJournal()}}, nil, nil)
		exec := &unsentRefreshExecutor{countingRefreshExecutor: countingRefreshExecutor{id: "single-use"}}
		exec.failures.Store(1 << 20)
		manager.RegisterExecutor(exec)
		registered, err := manager.Register(ctx, &Auth{ID: "a", Provider: "single-use", Status: StatusActive, Metadata: map[string]any{"access_token": "old", "refresh_token": "grant"}})
		if err != nil {
			t.Fatal(err)
		}
		manager.StartAutoRefresh(ctx, time.Hour)
		defer manager.StopAutoRefresh()
		rejected := &Error{Code: "unauthorized", Message: "unauthorized", HTTPStatus: http.StatusUnauthorized}
		if _, ok, err := manager.refreshAfterUnauthorizedForRequest(ctx, registered, rejected, false); ok || err != nil {
			t.Fatalf("refresh during the outage = %v, %v", ok, err)
		}
		time.Sleep(40 * time.Second)
		exec.failures.Store(0)
		time.Sleep(5 * time.Second)
		if current, _ := manager.GetByID("a"); authAccessToken(current) != "new" {
			t.Fatal("the credential was not refreshed within 5s of the outage")
		}
	})
}

// A credential uploaded during a refresh has a grant of its own, which the failure of the
// one before says nothing about.
func TestReplacedCredentialDoesNotShareTheOldRefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		manager := NewManager(savingSharedStore{sharedJournalStore{RefreshJournal: codex.NewMemoryRefreshJournal()}}, nil, nil)
		exec := &waitingExecutor{countingRefreshExecutor{id: "single-use"}}
		manager.RegisterExecutor(exec)
		register := func(generation string) {
			if _, err := manager.Register(ctx, &Auth{ID: "a", Provider: "single-use", Status: StatusActive, Metadata: map[string]any{"access_token": "at-" + generation, "refresh_token": "rt-" + generation}}); err != nil {
				t.Fatal(err)
			}
		}
		register("old")
		var requests sync.WaitGroup
		refresh := func() {
			requests.Go(func() {
				if _, err := manager.ForceRefreshAuth(ctx, "a"); !codex.IsRefreshPreSendError(err) {
					t.Errorf("refresh during the outage = %v", err)
				}
			})
		}
		refresh()
		synctest.Wait()
		register("new")
		refresh()
		requests.Wait()
		if calls := exec.refreshCalls.Load(); calls != 2 {
			t.Fatalf("%d refreshes, want one for each credential", calls)
		}
	})
}
