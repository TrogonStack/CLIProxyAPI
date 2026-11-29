package management

import (
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
)

// Request header values for the background usage fetch. They mirror what the
// management panel sends to the same endpoints, so the upstream sees the same
// client identity whether the panel or the proxy performs the fetch.
const (
	quotaUsageClaudeBetaHeader = "oauth-2025-04-20"
	quotaUsageClaudeUserAgent  = "claude-cli/2.1.280 (external, cli)"
	quotaUsageCodexUserAgent   = "codex-tui/0.149.1 (Mac OS 26.5.2; arm64) iTerm.app/3.6.11 (codex-tui; 0.149.1)"

	quotaUsageRequestTimeout = 30 * time.Second
	quotaUsageMaxBodyBytes   = 1 << 20
	quotaUsageMaxFirstDelay  = 30 * time.Second
)

// quotaUsageChecker periodically fetches provider usage for credentials benched
// by a quota cooldown and releases the ones whose usage shows headroom.
type quotaUsageChecker struct {
	h *Handler
	// interval returns the current check interval; zero disables the check.
	interval func() time.Duration
	// firstDelay returns the delay before the first check after (re)scheduling.
	firstDelay func(interval time.Duration) time.Duration

	cancel context.CancelFunc
	done   chan struct{}
}

func newQuotaUsageChecker(h *Handler) *quotaUsageChecker {
	return &quotaUsageChecker{
		h:          h,
		interval:   h.configuredQuotaUsageInterval(),
		firstDelay: defaultQuotaUsageFirstDelay,
	}
}

func defaultQuotaUsageFirstDelay(interval time.Duration) time.Duration {
	limit := min(interval, quotaUsageMaxFirstDelay)
	if limit <= 0 {
		return 0
	}
	return rand.N(limit)
}

// configuredQuotaUsageInterval returns a reader of the configured interval that
// logs invalid or clamped values once per distinct raw value.
func (h *Handler) configuredQuotaUsageInterval() func() time.Duration {
	var lastRaw string
	var seen bool
	return func() time.Duration {
		h.mu.Lock()
		raw := ""
		if h.cfg != nil {
			raw = h.cfg.QuotaUsageCheckInterval
		}
		h.mu.Unlock()

		interval, clamped, errParse := config.ParseQuotaUsageCheckInterval(raw)
		if !seen || raw != lastRaw {
			seen = true
			lastRaw = raw
			switch {
			case errParse != nil:
				log.WithError(errParse).Warn("quota usage check disabled: invalid interval")
			case clamped:
				log.Warnf("quota-usage-check-interval is below the minimum; using %s", config.MinQuotaUsageCheckInterval)
			}
		}
		if errParse != nil {
			return 0
		}
		return interval
	}
}

// wakeQuotaUsageChecker tells a running checker to re-read its interval.
func (h *Handler) wakeQuotaUsageChecker() {
	if h == nil || h.quotaCheckWake == nil {
		return
	}
	select {
	case h.quotaCheckWake <- struct{}{}:
	default:
	}
}

// StartQuotaUsageChecker starts the background quota usage checker. It is a
// no-op when already running. The checker idles while the configured interval
// is zero and follows config reloads. It stops when ctx ends or
// StopQuotaUsageChecker is called.
func (h *Handler) StartQuotaUsageChecker(ctx context.Context) {
	if h == nil {
		return
	}
	h.quotaCheckerMu.Lock()
	defer h.quotaCheckerMu.Unlock()
	if h.quotaChecker != nil {
		return
	}
	h.quotaChecker = newQuotaUsageChecker(h)
	h.quotaChecker.start(ctx)
}

// StopQuotaUsageChecker stops the checker and waits for an in-flight check to end.
func (h *Handler) StopQuotaUsageChecker() {
	if h == nil {
		return
	}
	h.quotaCheckerMu.Lock()
	checker := h.quotaChecker
	h.quotaChecker = nil
	h.quotaCheckerMu.Unlock()
	if checker != nil {
		checker.stop()
	}
}

func (c *quotaUsageChecker) start(parent context.Context) {
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithCancel(parent)
	c.cancel = cancel
	c.done = make(chan struct{})
	go func() {
		defer close(c.done)
		c.loop(ctx)
	}()
}

func (c *quotaUsageChecker) stop() {
	if c.cancel != nil {
		c.cancel()
	}
	if c.done != nil {
		<-c.done
	}
}

func (c *quotaUsageChecker) loop(ctx context.Context) {
	for {
		interval := c.interval()
		if interval <= 0 {
			select {
			case <-ctx.Done():
				return
			case <-c.h.quotaCheckWake:
				continue
			}
		}
		if !c.runSchedule(ctx, interval) {
			return
		}
	}
}

// runSchedule checks on a timer until ctx ends or the interval changes. It
// returns false when ctx ended.
func (c *quotaUsageChecker) runSchedule(ctx context.Context, interval time.Duration) bool {
	delay := c.firstDelay(interval)
	for {
		timer := time.NewTimer(delay)
	wait:
		for {
			select {
			case <-ctx.Done():
				timer.Stop()
				return false
			case <-c.h.quotaCheckWake:
				if c.interval() != interval {
					timer.Stop()
					return true
				}
			case <-timer.C:
				break wait
			}
		}
		c.runOnce(ctx, interval)
		if ctx.Err() != nil {
			return false
		}
		delay = interval
	}
}

// runOnce checks every benched Claude and Codex credential sequentially.
func (c *quotaUsageChecker) runOnce(ctx context.Context, interval time.Duration) {
	h := c.h
	if h == nil || h.authManager == nil || h.authManager.HomeEnabled() {
		return
	}
	for _, auth := range h.authManager.List() {
		if ctx.Err() != nil {
			return
		}
		if errCheck := h.checkQuotaUsage(ctx, auth, interval); errCheck != nil && ctx.Err() == nil {
			log.WithFields(log.Fields{"auth_index": auth.EnsureIndex(), "provider": auth.Provider}).
				WithError(errCheck).Warn("quota usage check failed")
		}
	}
}

func quotaUsageEndpointForProvider(provider string) (quotaUsageEndpoint, bool) {
	provider = strings.TrimSpace(provider)
	for _, ep := range quotaUsageEndpoints {
		if strings.EqualFold(ep.Provider, provider) {
			return ep, true
		}
	}
	return quotaUsageEndpoint{}, false
}

// checkQuotaUsage fetches the usage endpoint for one benched auth and releases
// its cooldown when the response proves headroom. Auths that are not eligible
// are skipped without any request.
func (h *Handler) checkQuotaUsage(ctx context.Context, auth *coreauth.Auth, interval time.Duration) error {
	if auth == nil {
		return nil
	}
	ep, ok := quotaUsageEndpointForProvider(auth.Provider)
	if !ok {
		return nil
	}
	entry := log.WithFields(log.Fields{"auth_index": auth.EnsureIndex(), "provider": ep.Provider})
	if auth.Disabled || auth.Status == coreauth.StatusDisabled {
		entry.Debug("quota usage check skipped: auth disabled")
		return nil
	}
	now := time.Now()
	if quotaCooldownFingerprint(auth, now) == "" {
		entry.Debug("quota usage check skipped: no active quota cooldown")
		return nil
	}
	if remaining := quotaCooldownRemaining(auth, now); remaining < interval {
		entry.Debug("quota usage check skipped: cooldown ends before the next check")
		return nil
	}

	reqCtx, cancel := context.WithTimeout(ctx, quotaUsageRequestTimeout)
	defer cancel()

	token, errToken := h.resolveTokenForAuth(reqCtx, auth, "")
	if errToken != nil {
		return fmt.Errorf("resolve token: %w", errToken)
	}
	if token == "" {
		entry.Debug("quota usage check skipped: no token")
		return nil
	}

	target := url.URL{Scheme: ep.Scheme, Host: ep.Host, Path: ep.Path}
	req, errReq := http.NewRequestWithContext(reqCtx, http.MethodGet, target.String(), nil)
	if errReq != nil {
		return fmt.Errorf("build request: %w", errReq)
	}
	setQuotaUsageHeaders(req.Header, ep.Provider, token, auth)

	// The fence is captured immediately before the request so a 429 recorded
	// while it is in flight is not cleared.
	fence := h.quotaReleaseFence(auth)
	client := &http.Client{Transport: h.apiCallTransport(auth, "")}
	resp, errDo := client.Do(req)
	if errDo != nil {
		return fmt.Errorf("fetch usage: %w", errDo)
	}
	defer func() {
		if errClose := resp.Body.Close(); errClose != nil {
			log.Debugf("quota usage check: response body close error: %v", errClose)
		}
	}()
	body, errRead := io.ReadAll(io.LimitReader(resp.Body, quotaUsageMaxBodyBytes))
	if errRead != nil {
		return fmt.Errorf("read usage response: %w", errRead)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("usage endpoint returned status %d", resp.StatusCode)
	}
	h.releaseQuotaCooldownForEndpoint(ctx, auth, fence, ep, resp.StatusCode, body)
	return nil
}

func setQuotaUsageHeaders(header http.Header, provider, token string, auth *coreauth.Auth) {
	header.Set("Authorization", "Bearer "+token)
	header.Set("Content-Type", "application/json")
	switch strings.ToLower(provider) {
	case "claude":
		header.Set("anthropic-beta", quotaUsageClaudeBetaHeader)
		header.Set("User-Agent", quotaUsageClaudeUserAgent)
	case "codex":
		header.Set("User-Agent", quotaUsageCodexUserAgent)
		if accountID := codexAccountID(auth); accountID != "" {
			header.Set("Chatgpt-Account-Id", accountID)
		}
	}
}

// codexAccountID reads the ChatGPT account id from auth metadata, the same
// field the Codex executor sends as Chatgpt-Account-Id.
func codexAccountID(auth *coreauth.Auth) string {
	if auth == nil || auth.Metadata == nil {
		return ""
	}
	accountID, _ := auth.Metadata["account_id"].(string)
	return strings.TrimSpace(accountID)
}
