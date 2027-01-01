package auth

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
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
