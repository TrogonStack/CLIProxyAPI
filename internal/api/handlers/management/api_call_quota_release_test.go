package management

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

const (
	claudeUsageHeadroom = `{"five_hour":{"utilization":12.5,"resets_at":"2030-01-01T00:00:00Z"},"seven_day":{"utilization":40,"resets_at":"2030-01-01T00:00:00Z"},"seven_day_opus":null,"extra_usage":{"utilization":100}}`
	claudeUsageFull     = `{"five_hour":{"utilization":12.5},"seven_day":{"utilization":100}}`
	codexUsageHeadroom  = `{"rate_limit":{"allowed":true,"limit_reached":false,"primary_window":{"used_percent":10},"secondary_window":{"used_percent":99}}}`
)

func newQuotaReleaseHandler(t *testing.T, provider string) (*Handler, *coreauth.Manager, *coreauth.Auth) {
	t.Helper()
	manager := coreauth.NewManager(nil, &coreauth.RoundRobinSelector{}, nil)
	ctx := coreauth.WithSkipPersist(context.Background())
	auth := &coreauth.Auth{ID: provider + ":oauth:quota-release", Provider: provider, Status: coreauth.StatusActive}
	if _, errReg := manager.Register(ctx, auth); errReg != nil {
		t.Fatalf("Register: %v", errReg)
	}
	h := NewHandler(&internalconfig.Config{}, "", manager)
	return h, manager, auth
}

func markQuota429(manager *coreauth.Manager, auth *coreauth.Auth, retry time.Duration) {
	manager.MarkResult(coreauth.WithSkipPersist(context.Background()), coreauth.Result{
		AuthID:          auth.ID,
		Provider:        auth.Provider,
		Model:           "test-model",
		Error:           &coreauth.Error{Code: "rate_limit_error", Message: "rate limited", HTTPStatus: http.StatusTooManyRequests},
		RetryAfter:      &retry,
		CredentialScope: true,
	})
}

func hasQuotaCooldown(manager *coreauth.Manager, id string) bool {
	current, ok := manager.GetByID(id)
	return ok && quotaCooldownFingerprint(current, time.Now()) != ""
}

func TestReleaseQuotaCooldownAfterUsage(t *testing.T) {
	claudeURL := "https://api.anthropic.com/api/oauth/usage?x=1"
	codexURL := "https://chatgpt.com/backend-api/wham/usage"

	tests := []struct {
		name         string
		provider     string
		method       string
		url          string
		status       int
		hostOverride bool
		body         string
		noCooldown   bool
		wantCleared  bool
	}{
		{name: "claude headroom", provider: "claude", method: "GET", url: claudeURL, status: 200, body: claudeUsageHeadroom, wantCleared: true},
		{name: "claude provider case-insensitive", provider: "Claude", method: "GET", url: claudeURL, status: 200, body: claudeUsageHeadroom, wantCleared: true},
		{name: "claude window full", provider: "claude", method: "GET", url: claudeURL, status: 200, body: claudeUsageFull},
		{name: "claude no windows", provider: "claude", method: "GET", url: claudeURL, status: 200, body: `{"extra_usage":{"utilization":1}}`},
		{name: "claude non-numeric utilization", provider: "claude", method: "GET", url: claudeURL, status: 200, body: `{"five_hour":{"utilization":"10"}}`},
		{name: "codex headroom", provider: "codex", method: "GET", url: codexURL, status: 200, body: codexUsageHeadroom, wantCleared: true},
		{name: "codex limit reached", provider: "codex", method: "GET", url: codexURL, status: 200, body: `{"rate_limit":{"limit_reached":true,"primary_window":{"used_percent":10}}}`},
		{name: "codex limit_reached missing", provider: "codex", method: "GET", url: codexURL, status: 200, body: `{"rate_limit":{"primary_window":{"used_percent":10}}}`},
		{name: "codex not allowed", provider: "codex", method: "GET", url: codexURL, status: 200, body: `{"rate_limit":{"allowed":false,"limit_reached":false}}`},
		{name: "codex window full", provider: "codex", method: "GET", url: codexURL, status: 200, body: `{"rate_limit":{"limit_reached":false,"secondary_window":{"used_percent":100}}}`},
		{name: "codex missing rate_limit", provider: "codex", method: "GET", url: codexURL, status: 200, body: `{"plan_type":"pro"}`},
		{name: "codex additional limit ok", provider: "codex", method: "GET", url: codexURL, status: 200, body: `{"rate_limit":{"limit_reached":false},"additional_rate_limits":[{"rate_limit":{"limit_reached":false,"primary_window":{"used_percent":5}}}]}`, wantCleared: true},
		{name: "codex additional limit exhausted", provider: "codex", method: "GET", url: codexURL, status: 200, body: `{"rate_limit":{"limit_reached":false},"additional_rate_limits":[{"rate_limit":{"limit_reached":true}}]}`},
		{name: "codex additional limit malformed", provider: "codex", method: "GET", url: codexURL, status: 200, body: `{"rate_limit":{"limit_reached":false},"additional_rate_limits":"x"}`},
		{name: "wrong provider for url", provider: "codex", method: "GET", url: claudeURL, status: 200, body: claudeUsageHeadroom},
		{name: "non-200", provider: "claude", method: "GET", url: claudeURL, status: 500, body: claudeUsageHeadroom},
		{name: "non-GET", provider: "claude", method: "POST", url: claudeURL, status: 200, body: claudeUsageHeadroom},
		{name: "host override", provider: "claude", method: "GET", url: claudeURL, status: 200, hostOverride: true, body: claudeUsageHeadroom},
		{name: "unknown url", provider: "claude", method: "GET", url: "https://api.anthropic.com/api/oauth/other", status: 200, body: claudeUsageHeadroom},
		{name: "http scheme", provider: "claude", method: "GET", url: "http://api.anthropic.com/api/oauth/usage", status: 200, body: claudeUsageHeadroom},
		{name: "lookalike host", provider: "claude", method: "GET", url: "https://api.anthropic.com.evil.test/api/oauth/usage", status: 200, body: claudeUsageHeadroom},
		{name: "malformed json", provider: "claude", method: "GET", url: claudeURL, status: 200, body: `{"five_hour":`},
		{name: "json array", provider: "claude", method: "GET", url: claudeURL, status: 200, body: `[1]`},
		{name: "no active cooldown", provider: "claude", method: "GET", url: claudeURL, status: 200, body: claudeUsageHeadroom, noCooldown: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h, manager, auth := newQuotaReleaseHandler(t, tc.provider)
			if !tc.noCooldown {
				markQuota429(manager, auth, 48*time.Hour)
				if !hasQuotaCooldown(manager, auth.ID) {
					t.Fatal("precondition: expected active quota cooldown")
				}
			}
			fence := h.quotaReleaseFence(auth)
			target, errParse := url.Parse(tc.url)
			if errParse != nil {
				t.Fatalf("parse url: %v", errParse)
			}
			h.releaseQuotaCooldownAfterUsage(context.Background(), auth, fence, tc.method, tc.hostOverride, target, tc.status, []byte(tc.body))

			cooling := hasQuotaCooldown(manager, auth.ID)
			if tc.wantCleared && cooling {
				t.Fatal("expected cooldown to be cleared")
			}
			if !tc.wantCleared && !tc.noCooldown && !cooling {
				t.Fatal("expected cooldown to remain")
			}
		})
	}
}

func TestReleaseQuotaCooldownAfterUsageRaceFence(t *testing.T) {
	h, manager, auth := newQuotaReleaseHandler(t, "claude")
	markQuota429(manager, auth, 24*time.Hour)
	fence := h.quotaReleaseFence(auth)

	// A newer 429 lands while the usage call is in flight.
	markQuota429(manager, auth, 72*time.Hour)

	target, _ := url.Parse("https://api.anthropic.com/api/oauth/usage")
	h.releaseQuotaCooldownAfterUsage(context.Background(), auth, fence, http.MethodGet, false, target, http.StatusOK, []byte(claudeUsageHeadroom))
	if !hasQuotaCooldown(manager, auth.ID) {
		t.Fatal("cooldown recorded during the request must not be cleared")
	}
}

func TestReleaseQuotaCooldownAfterUsageNilSafe(t *testing.T) {
	var h *Handler
	target, _ := url.Parse("https://api.anthropic.com/api/oauth/usage")
	h.releaseQuotaCooldownAfterUsage(context.Background(), nil, "x", http.MethodGet, false, target, http.StatusOK, nil)
	if got := h.quotaReleaseFence(nil); got != "" {
		t.Fatalf("fence = %q, want empty", got)
	}
}

func TestAPICallReleasesQuotaCooldownEndToEnd(t *testing.T) {
	gin.SetMode(gin.TestMode)

	tests := []struct {
		name        string
		upstream    string
		wantCleared bool
	}{
		{name: "headroom", upstream: claudeUsageHeadroom, wantCleared: true},
		{name: "exhausted", upstream: claudeUsageFull},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(tc.upstream))
			}))
			defer upstream.Close()
			upstreamURL, errParse := url.Parse(upstream.URL)
			if errParse != nil {
				t.Fatalf("parse upstream: %v", errParse)
			}

			original := quotaUsageEndpoints
			quotaUsageEndpoints = []quotaUsageEndpoint{{
				Scheme: upstreamURL.Scheme, Host: upstreamURL.Host, Path: "/api/oauth/usage",
				Provider: "claude", HasHeadroom: claudeUsageHasHeadroom,
			}}
			defer func() { quotaUsageEndpoints = original }()

			h, manager, auth := newQuotaReleaseHandler(t, "claude")
			markQuota429(manager, auth, 48*time.Hour)
			listed := manager.List()
			if len(listed) != 1 {
				t.Fatalf("auths = %d, want 1", len(listed))
			}
			listed[0].EnsureIndex()

			router := gin.New()
			router.POST("/", h.APICall)
			payload, _ := json.Marshal(map[string]any{
				"auth_index": listed[0].Index,
				"method":     "GET",
				"url":        upstream.URL + "/api/oauth/usage",
			})
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(string(payload)))
			req.Header.Set("Content-Type", "application/json")
			router.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
			}
			var response apiCallResponse
			if errDecode := json.Unmarshal(rec.Body.Bytes(), &response); errDecode != nil {
				t.Fatalf("decode: %v", errDecode)
			}
			if response.StatusCode != http.StatusOK || response.Body != tc.upstream {
				t.Fatalf("response altered: status=%d body=%q", response.StatusCode, response.Body)
			}
			var raw map[string]any
			if errDecode := json.Unmarshal(rec.Body.Bytes(), &raw); errDecode != nil {
				t.Fatalf("decode raw: %v", errDecode)
			}
			if len(raw) != 3 {
				t.Fatalf("response fields = %v, want exactly status_code, header, body", raw)
			}
			if cooling := hasQuotaCooldown(manager, auth.ID); cooling == tc.wantCleared {
				t.Fatalf("cooling = %v, wantCleared = %v", cooling, tc.wantCleared)
			}
		})
	}
}
