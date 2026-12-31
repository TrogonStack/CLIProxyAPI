package management

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/codex"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// journalingAuthStore is a store whose refresh journal every replica shares.
type journalingAuthStore struct {
	memoryAuthStore
	codex.RefreshJournal
}

func (*journalingAuthStore) SharesRefreshJournal() bool { return true }

func TestResolveXAITokenSharesTheRefreshJournal(t *testing.T) {
	var requests atomic.Int32
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"new-access","refresh_token":"new-refresh","token_type":"Bearer","expires_in":3600}`))
	}))
	defer provider.Close()

	journal := codex.NewMemoryRefreshJournal()
	for replica := range 2 {
		manager := coreauth.NewManager(&journalingAuthStore{RefreshJournal: journal}, nil, nil)
		auth := &coreauth.Auth{ID: "xai.json", FileName: "xai.json", Provider: "xai", Metadata: map[string]any{
			"type": "xai", "auth_kind": "oauth", "access_token": "old-access", "refresh_token": "shared-grant",
			"expired": time.Now().Add(-time.Hour).Format(time.RFC3339), "token_endpoint": provider.URL,
		}}
		if _, err := manager.Register(context.Background(), auth); err != nil {
			t.Fatal(err)
		}
		h := &Handler{cfg: &config.Config{}, authManager: manager}
		token, err := h.resolveXAIToken(context.Background(), auth, "")
		if err != nil || token != "new-access" {
			t.Fatalf("replica %d: token = %q, %v", replica, token, err)
		}
	}
	if got := requests.Load(); got != 1 {
		t.Fatalf("two replicas sent the grant %d times, want 1", got)
	}
}
