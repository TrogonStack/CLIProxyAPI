package xai

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/codex"
)

func TestRefreshTokensJournalSendsOnceAndNeverReplaysALostResponse(t *testing.T) {
	resetXAIRefreshGroupForTest()
	t.Cleanup(resetXAIRefreshGroupForTest)

	var requests atomic.Int32
	var lose, decline atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if lose.Load() {
			// A success cut short: the client cannot read the tokens it was issued.
			w.Header().Set("Content-Length", "100")
			w.WriteHeader(http.StatusOK)
			return
		}
		if decline.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  "new-access",
			"refresh_token": "new-refresh",
			"token_type":    "Bearer",
			"expires_in":    3600,
		})
	}))
	defer server.Close()

	journal := codex.NewMemoryRefreshJournal()
	ctx := codex.WithRefreshJournal(context.Background(), journal)
	auth := NewXAIAuth(nil)
	first, err := auth.RefreshTokens(ctx, "old-refresh", server.URL)
	if err != nil || first.AccessToken != "new-access" || first.RefreshToken != "new-refresh" {
		t.Fatalf("first refresh = %+v, %v", first, err)
	}
	late, err := auth.RefreshTokens(ctx, "old-refresh", server.URL)
	if err != nil || late.AccessToken != "new-access" || late.Expire != first.Expire {
		t.Fatalf("late refresh = %+v, %v", late, err)
	}
	if requests.Load() != 1 {
		t.Fatalf("requests = %d, want 1", requests.Load())
	}

	// A grant whose answer was lost is never sent again.
	lose.Store(true)
	before := requests.Load()
	for range 2 {
		if _, err := auth.RefreshTokens(ctx, "lost-refresh", server.URL); !codex.IsRefreshOutcomeUnknown(err) {
			t.Fatalf("lost grant = %v, want refresh_outcome_unknown", err)
		}
	}
	if got := requests.Load() - before; got != 1 {
		t.Fatalf("requests for the lost grant = %d, want 1", got)
	}

	// An error status issued no tokens, so the grant is sent again.
	lose.Store(false)
	decline.Store(true)
	if _, err := auth.RefreshTokens(ctx, "kept-refresh", server.URL); err == nil || codex.IsRefreshOutcomeUnknown(err) {
		t.Fatalf("declined grant = %v, want a retryable failure", err)
	}
	decline.Store(false)
	if got, err := auth.RefreshTokens(ctx, "kept-refresh", server.URL); err != nil || got.AccessToken != "new-access" {
		t.Fatalf("retry of a declined grant = %+v, %v", got, err)
	}
}
