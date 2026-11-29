package management

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// Tests in this file mutate the package-level quotaUsageEndpoints and must not run in parallel.

const (
	testCheckInterval = 5 * time.Minute
	testBenchLength   = 48 * time.Hour
	fixtureToken      = "fixture-token-value"
	fixtureAccountID  = "fixture-account-id"
)

type seenRequest struct {
	path   string
	header http.Header
}

type usageServer struct {
	*httptest.Server
	mu       sync.Mutex
	requests []seenRequest
	count    atomic.Int64
	// bodies maps a request path to the response body.
	bodies map[string]string
	status int
	// onRequest runs before the response is written.
	onRequest func()
}

func (u *usageServer) seen() []seenRequest {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]seenRequest(nil), u.requests...)
}

func newUsageServer(t *testing.T, claudeBody, codexBody string) *usageServer {
	t.Helper()
	us := &usageServer{
		bodies: map[string]string{"/api/oauth/usage": claudeBody, "/backend-api/wham/usage": codexBody},
		status: http.StatusOK,
	}
	us.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		us.mu.Lock()
		us.requests = append(us.requests, seenRequest{path: r.URL.Path, header: r.Header.Clone()})
		us.mu.Unlock()
		us.count.Add(1)
		if us.onRequest != nil {
			us.onRequest()
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(us.status)
		_, _ = io.WriteString(w, us.bodies[r.URL.Path])
	}))
	t.Cleanup(us.Close)

	parsed, errParse := url.Parse(us.URL)
	if errParse != nil {
		t.Fatalf("parse server url: %v", errParse)
	}
	original := quotaUsageEndpoints
	quotaUsageEndpoints = []quotaUsageEndpoint{
		{Scheme: parsed.Scheme, Host: parsed.Host, Path: "/api/oauth/usage", Provider: "claude", HasHeadroom: claudeUsageHasHeadroom},
		{Scheme: parsed.Scheme, Host: parsed.Host, Path: "/backend-api/wham/usage", Provider: "codex", HasHeadroom: codexUsageHasHeadroom},
	}
	t.Cleanup(func() { quotaUsageEndpoints = original })
	return us
}

type authSpec struct {
	id       string
	provider string
	bench    time.Duration
	metadata map[string]any
}

func newCheckerHandler(t *testing.T, specs ...authSpec) (*Handler, *coreauth.Manager) {
	t.Helper()
	manager := coreauth.NewManager(nil, &coreauth.RoundRobinSelector{}, nil)
	ctx := coreauth.WithSkipPersist(context.Background())
	for _, spec := range specs {
		metadata := spec.metadata
		if metadata == nil {
			metadata = map[string]any{"access_token": fixtureToken}
		}
		auth := &coreauth.Auth{ID: spec.id, Provider: spec.provider, Status: coreauth.StatusActive, Metadata: metadata}
		if _, errReg := manager.Register(ctx, auth); errReg != nil {
			t.Fatalf("Register %s: %v", spec.id, errReg)
		}
		if spec.bench > 0 {
			markQuota429(manager, auth, spec.bench)
			if !hasQuotaCooldown(manager, spec.id) {
				t.Fatalf("precondition: %s has no quota cooldown", spec.id)
			}
		}
	}
	return NewHandler(&internalconfig.Config{}, "", manager), manager
}

func runCheckerOnce(h *Handler, interval time.Duration) {
	newQuotaUsageChecker(h).runOnce(context.Background(), interval)
}

func TestQuotaUsageCheckerReleasesWithHeadroom(t *testing.T) {
	us := newUsageServer(t, claudeUsageHeadroom, codexUsageHeadroom)
	h, manager := newCheckerHandler(t,
		authSpec{id: "claude-1", provider: "claude", bench: testBenchLength},
		authSpec{id: "codex-1", provider: "Codex", bench: testBenchLength, metadata: map[string]any{"access_token": fixtureToken, "account_id": fixtureAccountID}},
	)
	runCheckerOnce(h, testCheckInterval)

	for _, id := range []string{"claude-1", "codex-1"} {
		if hasQuotaCooldown(manager, id) {
			t.Fatalf("%s: cooldown should be released", id)
		}
	}
	byPath := map[string]http.Header{}
	for _, req := range us.seen() {
		byPath[req.path] = req.header
	}
	if len(byPath) != 2 || us.count.Load() != 2 {
		t.Fatalf("requests = %d over %d paths, want 2 over 2", us.count.Load(), len(byPath))
	}

	claude := byPath["/api/oauth/usage"]
	if claude.Get("Authorization") != "Bearer "+fixtureToken {
		t.Fatal("claude Authorization header mismatch")
	}
	if claude.Get("anthropic-beta") != "oauth-2025-04-20" {
		t.Fatalf("claude anthropic-beta = %q", claude.Get("anthropic-beta"))
	}
	if claude.Get("User-Agent") != "claude-cli/2.1.280 (external, cli)" {
		t.Fatalf("claude User-Agent = %q", claude.Get("User-Agent"))
	}
	if claude.Get("Content-Type") != "application/json" {
		t.Fatalf("claude Content-Type = %q", claude.Get("Content-Type"))
	}
	if claude.Get("Chatgpt-Account-Id") != "" {
		t.Fatal("claude request must not carry Chatgpt-Account-Id")
	}

	codex := byPath["/backend-api/wham/usage"]
	if codex.Get("Authorization") != "Bearer "+fixtureToken {
		t.Fatal("codex Authorization header mismatch")
	}
	if codex.Get("Chatgpt-Account-Id") != fixtureAccountID {
		t.Fatal("codex Chatgpt-Account-Id header mismatch")
	}
	if codex.Get("User-Agent") != "codex-tui/0.149.1 (Mac OS 26.5.2; arm64) iTerm.app/3.6.11 (codex-tui; 0.149.1)" {
		t.Fatalf("codex User-Agent = %q", codex.Get("User-Agent"))
	}
	if codex.Get("anthropic-beta") != "" {
		t.Fatal("codex request must not carry anthropic-beta")
	}
}

func TestQuotaUsageCheckerCodexWithoutAccountID(t *testing.T) {
	us := newUsageServer(t, claudeUsageHeadroom, codexUsageHeadroom)
	h, manager := newCheckerHandler(t, authSpec{id: "codex-1", provider: "codex", bench: testBenchLength})
	runCheckerOnce(h, testCheckInterval)
	if hasQuotaCooldown(manager, "codex-1") {
		t.Fatal("cooldown should be released")
	}
	reqs := us.seen()
	if len(reqs) != 1 || reqs[0].header.Get("Chatgpt-Account-Id") != "" {
		t.Fatalf("expected one request without Chatgpt-Account-Id, got %d", len(reqs))
	}
}

func TestQuotaUsageCheckerKeepsCooldownWithoutHeadroom(t *testing.T) {
	tests := []struct {
		name     string
		provider string
		status   int
		claude   string
		codex    string
	}{
		{name: "claude exhausted", provider: "claude", status: 200, claude: claudeUsageFull},
		{name: "codex exhausted", provider: "codex", status: 200, codex: `{"rate_limit":{"limit_reached":true}}`},
		{name: "claude upstream 500", provider: "claude", status: 500, claude: claudeUsageHeadroom},
		{name: "codex upstream 500", provider: "codex", status: 500, codex: codexUsageHeadroom},
		{name: "claude malformed body", provider: "claude", status: 200, claude: `{"five_hour":`},
		{name: "codex malformed body", provider: "codex", status: 200, codex: `not json`},
		{name: "claude empty body", provider: "claude", status: 200},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			us := newUsageServer(t, tc.claude, tc.codex)
			us.status = tc.status
			h, manager := newCheckerHandler(t, authSpec{id: "a-1", provider: tc.provider, bench: testBenchLength})
			runCheckerOnce(h, testCheckInterval)
			if us.count.Load() != 1 {
				t.Fatalf("requests = %d, want 1", us.count.Load())
			}
			if !hasQuotaCooldown(manager, "a-1") {
				t.Fatal("cooldown must remain")
			}
		})
	}
}

func TestQuotaUsageCheckerMakesNoRequest(t *testing.T) {
	tests := []struct {
		name     string
		spec     authSpec
		interval time.Duration
	}{
		{name: "no cooldown claude", spec: authSpec{id: "a-1", provider: "claude"}, interval: testCheckInterval},
		{name: "no cooldown codex", spec: authSpec{id: "a-1", provider: "codex"}, interval: testCheckInterval},
		{name: "cooldown shorter than interval", spec: authSpec{id: "a-1", provider: "claude", bench: time.Hour}, interval: 2 * time.Hour},
		{name: "unsupported provider", spec: authSpec{id: "a-1", provider: "xai", bench: testBenchLength}, interval: testCheckInterval},
		{name: "no token", spec: authSpec{id: "a-1", provider: "claude", bench: testBenchLength, metadata: map[string]any{"note": "x"}}, interval: testCheckInterval},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			us := newUsageServer(t, claudeUsageHeadroom, codexUsageHeadroom)
			h, manager := newCheckerHandler(t, tc.spec)
			runCheckerOnce(h, tc.interval)
			if got := us.count.Load(); got != 0 {
				t.Fatalf("requests = %d, want 0", got)
			}
			if tc.spec.bench > 0 && !hasQuotaCooldown(manager, tc.spec.id) {
				t.Fatal("cooldown must remain")
			}
		})
	}
}

// The manager drops cooldown state when an auth is disabled, so the guard is
// exercised on a benched snapshot flipped to disabled, which is also what a
// disable racing the listing looks like.
func TestQuotaUsageCheckerSkipsDisabledAuth(t *testing.T) {
	for _, disable := range []func(*coreauth.Auth){
		func(a *coreauth.Auth) { a.Disabled = true },
		func(a *coreauth.Auth) { a.Status = coreauth.StatusDisabled },
	} {
		us := newUsageServer(t, claudeUsageHeadroom, codexUsageHeadroom)
		h, manager := newCheckerHandler(t, authSpec{id: "a-1", provider: "claude", bench: testBenchLength})
		snapshot, _ := manager.GetByID("a-1")
		disable(snapshot)
		if errCheck := h.checkQuotaUsage(context.Background(), snapshot, testCheckInterval); errCheck != nil {
			t.Fatalf("checkQuotaUsage: %v", errCheck)
		}
		if us.count.Load() != 0 || !hasQuotaCooldown(manager, "a-1") {
			t.Fatal("disabled auth must not be fetched or released")
		}
	}
}

func TestQuotaUsageCheckerCooldownLongerThanIntervalIsChecked(t *testing.T) {
	us := newUsageServer(t, claudeUsageHeadroom, codexUsageHeadroom)
	h, manager := newCheckerHandler(t, authSpec{id: "a-1", provider: "claude", bench: 3 * time.Hour})
	runCheckerOnce(h, 2*time.Hour)
	if us.count.Load() != 1 || hasQuotaCooldown(manager, "a-1") {
		t.Fatalf("requests = %d, cooling = %v; want 1 request and release", us.count.Load(), hasQuotaCooldown(manager, "a-1"))
	}
}

func TestQuotaUsageCheckerFingerprintChangeDuringFetch(t *testing.T) {
	us := newUsageServer(t, claudeUsageHeadroom, codexUsageHeadroom)
	h, manager := newCheckerHandler(t, authSpec{id: "a-1", provider: "claude", bench: 24 * time.Hour})
	auth, _ := manager.GetByID("a-1")
	us.onRequest = func() { markQuota429(manager, auth, 72*time.Hour) }

	runCheckerOnce(h, testCheckInterval)
	if us.count.Load() != 1 {
		t.Fatalf("requests = %d, want 1", us.count.Load())
	}
	if !hasQuotaCooldown(manager, "a-1") {
		t.Fatal("cooldown recorded during the fetch must not be cleared")
	}
}

func TestQuotaUsageCheckerSkipsWhenHomeEnabled(t *testing.T) {
	us := newUsageServer(t, claudeUsageHeadroom, codexUsageHeadroom)
	h, manager := newCheckerHandler(t, authSpec{id: "a-1", provider: "claude", bench: testBenchLength})
	manager.SetConfig(&internalconfig.Config{Home: internalconfig.HomeConfig{Enabled: true}})
	if !manager.HomeEnabled() {
		t.Fatal("precondition: home should be enabled")
	}
	runCheckerOnce(h, testCheckInterval)
	if got := us.count.Load(); got != 0 {
		t.Fatalf("requests = %d, want 0", got)
	}
}

func TestQuotaUsageCheckerOnlyBenchedAuthsAreFetched(t *testing.T) {
	us := newUsageServer(t, claudeUsageHeadroom, codexUsageHeadroom)
	h, manager := newCheckerHandler(t,
		authSpec{id: "benched", provider: "claude", bench: testBenchLength},
		authSpec{id: "free", provider: "claude"},
		authSpec{id: "other", provider: "xai", bench: testBenchLength},
	)
	runCheckerOnce(h, testCheckInterval)
	if us.count.Load() != 1 {
		t.Fatalf("requests = %d, want 1", us.count.Load())
	}
	if hasQuotaCooldown(manager, "benched") || !hasQuotaCooldown(manager, "other") {
		t.Fatal("only the benched claude auth should be released")
	}
}

func TestQuotaUsageCheckerRunOnceHonorsCancelledContext(t *testing.T) {
	us := newUsageServer(t, claudeUsageHeadroom, codexUsageHeadroom)
	h, manager := newCheckerHandler(t, authSpec{id: "a-1", provider: "claude", bench: testBenchLength})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	newQuotaUsageChecker(h).runOnce(ctx, testCheckInterval)
	if us.count.Load() != 0 || !hasQuotaCooldown(manager, "a-1") {
		t.Fatal("cancelled context must not fetch or release")
	}
}

func TestQuotaUsageCheckerDefaultIntervalFollowsConfig(t *testing.T) {
	h := NewHandler(&internalconfig.Config{}, "", nil)
	read := h.configuredQuotaUsageInterval()
	cases := []struct {
		raw  string
		want time.Duration
	}{
		{"", 0},
		{"0", 0},
		{"30m", 30 * time.Minute},
		{"1m", internalconfig.MinQuotaUsageCheckInterval},
		{"garbage", 0},
	}
	for _, tc := range cases {
		h.SetConfig(&internalconfig.Config{QuotaUsageCheckInterval: tc.raw})
		if got := read(); got != tc.want {
			t.Fatalf("raw %q: interval = %v, want %v", tc.raw, got, tc.want)
		}
	}
}

func newLoopChecker(h *Handler, interval *atomic.Int64) *quotaUsageChecker {
	return &quotaUsageChecker{
		h:          h,
		interval:   func() time.Duration { return time.Duration(interval.Load()) },
		firstDelay: func(time.Duration) time.Duration { return 0 },
	}
}

func waitFor(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(10 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

func TestQuotaUsageCheckerLifecycleStopsPromptly(t *testing.T) {
	us := newUsageServer(t, claudeUsageExhausted(), codexUsageHeadroom)
	got := make(chan struct{}, 64)
	us.onRequest = func() {
		select {
		case got <- struct{}{}:
		default:
		}
	}
	h, _ := newCheckerHandler(t, authSpec{id: "a-1", provider: "claude", bench: testBenchLength})
	var interval atomic.Int64
	// A tiny interval is injected so the loop ticks quickly; the cooldown is far longer.
	interval.Store(int64(10 * time.Millisecond))
	checker := newLoopChecker(h, &interval)
	checker.start(context.Background())

	waitFor(t, got, "first fetch")
	waitFor(t, got, "second fetch")

	stopped := make(chan struct{})
	go func() {
		checker.stop()
		close(stopped)
	}()
	waitFor(t, stopped, "stop")

	after := us.count.Load()
	// Allow any straggler request that was already in flight to be counted, then
	// verify the loop is really gone by checking the done channel and the count
	// stay stable across a synchronization point rather than sleeping.
	select {
	case <-checker.done:
	default:
		t.Fatal("checker goroutine still running after stop")
	}
	if us.count.Load() != after {
		t.Fatal("request observed after stop")
	}
}

func TestQuotaUsageCheckerStopWaitsForInFlightCheck(t *testing.T) {
	us := newUsageServer(t, claudeUsageHeadroom, codexUsageHeadroom)
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	us.onRequest = func() {
		once.Do(func() { close(started) })
		<-release
	}
	h, _ := newCheckerHandler(t, authSpec{id: "a-1", provider: "claude", bench: testBenchLength})
	var interval atomic.Int64
	interval.Store(int64(time.Hour))
	checker := newLoopChecker(h, &interval)
	checker.start(context.Background())
	waitFor(t, started, "in-flight fetch")

	stopped := make(chan struct{})
	go func() {
		checker.stop()
		close(stopped)
	}()
	// The context is cancelled by stop, which aborts the client side; unblock the
	// server handler so httptest can close cleanly.
	close(release)
	waitFor(t, stopped, "stop")
	select {
	case <-checker.done:
	default:
		t.Fatal("goroutine not finished after stop returned")
	}
}

func TestQuotaUsageCheckerHandlerStartStop(t *testing.T) {
	us := newUsageServer(t, claudeUsageHeadroom, codexUsageHeadroom)
	h, manager := newCheckerHandler(t, authSpec{id: "a-1", provider: "claude", bench: testBenchLength})
	// Disabled by default: starting must not fetch anything.
	h.StartQuotaUsageChecker(context.Background())
	h.StartQuotaUsageChecker(context.Background())
	h.StopQuotaUsageChecker()
	h.StopQuotaUsageChecker()
	if us.count.Load() != 0 || !hasQuotaCooldown(manager, "a-1") {
		t.Fatal("disabled checker must not fetch")
	}
	var nilHandler *Handler
	nilHandler.StartQuotaUsageChecker(context.Background())
	nilHandler.StopQuotaUsageChecker()
}

func TestQuotaUsageCheckerReloadEnablesAndDisables(t *testing.T) {
	us := newUsageServer(t, claudeUsageHeadroom, codexUsageHeadroom)
	got := make(chan struct{}, 64)
	us.onRequest = func() {
		select {
		case got <- struct{}{}:
		default:
		}
	}
	h, manager := newCheckerHandler(t, authSpec{id: "a-1", provider: "claude", bench: testBenchLength})
	var interval atomic.Int64
	checker := newLoopChecker(h, &interval)
	checker.start(context.Background())
	defer checker.stop()

	// Disabled: a reload that keeps it disabled must not fetch.
	h.wakeQuotaUsageChecker()
	if us.count.Load() != 0 {
		t.Fatal("disabled checker fetched")
	}

	// A reload that enables the interval triggers a check.
	interval.Store(int64(time.Hour))
	h.wakeQuotaUsageChecker()
	waitFor(t, got, "fetch after enabling")
	// The release happens after the response; wait for it deterministically.
	deadline := time.After(10 * time.Second)
	for hasQuotaCooldown(manager, "a-1") {
		select {
		case <-deadline:
			t.Fatal("cooldown not released after enabling")
		default:
			time.Sleep(time.Millisecond)
		}
	}
}

func claudeUsageExhausted() string { return claudeUsageFull }
