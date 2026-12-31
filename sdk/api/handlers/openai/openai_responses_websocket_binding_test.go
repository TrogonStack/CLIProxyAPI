package openai

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/gin-gonic/gin"
	sdkaccess "github.com/router-for-me/CLIProxyAPI/v8/sdk/access"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/api/handlers"
	sdkconfig "github.com/router-for-me/CLIProxyAPI/v8/sdk/config"
)

type reboundWebsocketAccessProvider struct {
	allowed atomic.Value
}

func (p *reboundWebsocketAccessProvider) Identifier() string { return "rebound" }

func (p *reboundWebsocketAccessProvider) Authenticate(_ context.Context, _ *http.Request) (*sdkaccess.Result, *sdkaccess.AuthError) {
	allowed, _ := p.allowed.Load().([]string)
	return &sdkaccess.Result{Principal: "key-1", Provider: p.Identifier(), AllowedAuths: allowed}, nil
}

func TestWebsocketTurnRefusesAChangedBindingWithoutTouchingContext(t *testing.T) {
	provider := &reboundWebsocketAccessProvider{}
	provider.allowed.Store([]string{"cred-a.json"})
	access := sdkaccess.NewManager()
	access.SetProviders([]sdkaccess.Provider{provider})
	h := NewOpenAIResponsesAPIHandler(handlers.NewBaseAPIHandlers(&sdkconfig.SDKConfig{}, nil))
	h.AccessManager = access

	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodGet, "/ping", nil)
	c.Set(sdkaccess.AllowedAuthsContextKey, []string{"cred-a.json"})
	turn := httptest.NewRequest(http.MethodGet, "/v1/responses", nil)

	bound := turnBindingOf(c)
	principal, errAuth := h.authenticateBoundTurn(c, turn, []byte(`{}`), "gpt-5.5", "key-1", bound)
	if errAuth != nil || principal != "key-1" {
		t.Fatalf("turn auth: principal=%q err=%v", principal, errAuth)
	}

	provider.allowed.Store([]string{"cred-b.json"})
	if principal, errAuth = h.authenticateBoundTurn(c, turn, []byte(`{}`), "gpt-5.5", "key-1", bound); errAuth == nil || errAuth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("a rebound frame rode the stale binding: principal=%q err=%v", principal, errAuth)
	}
	// Another principal is reported as such, for the caller to refuse.
	if principal, errAuth = h.authenticateBoundTurn(c, turn, []byte(`{}`), "gpt-5.5", "key-0", bound); errAuth != nil || principal != "key-1" {
		t.Fatalf("turn auth of another principal: principal=%q err=%v", principal, errAuth)
	}
	if got := sdkaccess.AllowedAuthsFromGin(c); len(got) != 1 || got[0] != "cred-a.json" {
		t.Fatalf("a follow-up frame rewrote the shared gin restriction: %v", got)
	}
}

func TestSameAllowedAuths(t *testing.T) {
	cases := []struct {
		name string
		a, b []string
		want bool
	}{
		{"both unrestricted", nil, []string{}, true},
		{"same order", []string{"a", "b"}, []string{"a", "b"}, true},
		{"different order", []string{"a", "b"}, []string{"b", "a"}, true},
		{"unrestricted vs bound", nil, []string{"a"}, false},
		{"bound vs unrestricted", []string{"a"}, nil, false},
		{"different member", []string{"a"}, []string{"b"}, false},
		{"duplicate vs distinct", []string{"a", "a"}, []string{"a", "b"}, false},
	}
	for _, tc := range cases {
		if got := sameAllowedAuths(tc.a, tc.b); got != tc.want {
			t.Errorf("%s: sameAllowedAuths(%v, %v) = %v, want %v", tc.name, tc.a, tc.b, got, tc.want)
		}
	}
}
