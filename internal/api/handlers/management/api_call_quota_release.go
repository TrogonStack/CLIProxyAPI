package management

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/MoeForge/moego/json"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
)

// quotaUsageEndpoint describes a provider usage endpoint whose successful
// response can prove that a locally recorded quota cooldown is stale.
type quotaUsageEndpoint struct {
	Scheme   string
	Host     string
	Path     string
	Provider string
	// HasHeadroom reports whether the response body proves every quota window
	// still has capacity. It must return false for anything unexpected.
	HasHeadroom func(body []byte) bool
}

// quotaUsageEndpoints is a variable so tests can point it at a local server.
var quotaUsageEndpoints = []quotaUsageEndpoint{
	{Scheme: "https", Host: "api.anthropic.com", Path: "/api/oauth/usage", Provider: "claude", HasHeadroom: claudeUsageHasHeadroom},
	{Scheme: "https", Host: "chatgpt.com", Path: "/backend-api/wham/usage", Provider: "codex", HasHeadroom: codexUsageHasHeadroom},
}

func matchQuotaUsageEndpoint(u *url.URL) (quotaUsageEndpoint, bool) {
	if u == nil {
		return quotaUsageEndpoint{}, false
	}
	for _, ep := range quotaUsageEndpoints {
		if strings.EqualFold(u.Scheme, ep.Scheme) && strings.EqualFold(u.Host, ep.Host) && u.Path == ep.Path {
			return ep, true
		}
	}
	return quotaUsageEndpoint{}, false
}

// quotaCooldownFingerprint summarizes the active quota cooldowns of an auth.
// It is empty when no quota cooldown is active. Any newly recorded or extended
// cooldown changes the fingerprint.
func quotaCooldownFingerprint(auth *coreauth.Auth, now time.Time) string {
	if auth == nil {
		return ""
	}
	var sb strings.Builder
	for _, view := range coreauth.CooldownSnapshotForAuth(auth, now) {
		if view.Reason != "credential_quota" && view.Reason != "quota" {
			continue
		}
		fmt.Fprintf(&sb, "%s|%s|%s|%d;", view.Scope, view.ModelKey, view.Reason, view.RetryAt.UnixNano())
	}
	return sb.String()
}

// quotaReleaseFence captures the quota cooldown state before the upstream
// usage request is sent, so a 429 recorded while it is in flight is not cleared.
func (h *Handler) quotaReleaseFence(auth *coreauth.Auth) string {
	if h == nil || h.authManager == nil || auth == nil || strings.TrimSpace(auth.ID) == "" {
		return ""
	}
	current, ok := h.authManager.GetByID(auth.ID)
	if !ok {
		return ""
	}
	return quotaCooldownFingerprint(current, time.Now())
}

// quotaCooldownRemaining reports how long the longest active quota cooldown of
// an auth still lasts. It is zero when no quota cooldown is active.
func quotaCooldownRemaining(auth *coreauth.Auth, now time.Time) time.Duration {
	if auth == nil {
		return 0
	}
	var longest time.Duration
	for _, view := range coreauth.CooldownSnapshotForAuth(auth, now) {
		if view.Reason != "credential_quota" && view.Reason != "quota" {
			continue
		}
		if remaining := view.RetryAt.Sub(now); remaining > longest {
			longest = remaining
		}
	}
	return longest
}

// apiCallSendsAuthToken reports whether the api-call request authorizes with the
// selected credential's own token. Only then does the usage response describe
// that credential, so a literal or missing Authorization header disables the
// cooldown release.
func apiCallSendsAuthToken(headers map[string]string) bool {
	found := false
	for key, value := range headers {
		if !strings.EqualFold(strings.TrimSpace(key), "authorization") {
			continue
		}
		if found || strings.TrimSpace(value) != "Bearer $TOKEN$" {
			return false
		}
		found = true
	}
	return found
}

// claudeUsageWindowKeys are the window keys the management panel renders. A
// known window whose value is neither null nor an object makes the response
// unreadable as proof of headroom.
var claudeUsageWindowKeys = map[string]struct{}{
	"five_hour": {}, "seven_day": {}, "seven_day_oauth_apps": {}, "seven_day_opus": {},
	"seven_day_sonnet": {}, "seven_day_cowork": {}, "iguana_necktie": {},
}

// releaseQuotaCooldownAfterUsage clears a stale quota cooldown when a usage
// endpoint response proves the credential has headroom. It never fails the
// caller and never alters the api-call response.
func (h *Handler) releaseQuotaCooldownAfterUsage(ctx context.Context, auth *coreauth.Auth, fence, method string, hostOverridden bool, target *url.URL, status int, body []byte) {
	if h == nil || h.authManager == nil || auth == nil {
		return
	}
	if method != http.MethodGet || hostOverridden {
		return
	}
	ep, ok := matchQuotaUsageEndpoint(target)
	if !ok {
		return
	}
	h.releaseQuotaCooldownForEndpoint(ctx, auth, fence, ep, status, body)
}

// releaseQuotaCooldownForEndpoint is the single release path shared by the
// api-call hook and the background checker. fence must have been captured
// before the usage request was sent. It reports whether a cooldown was released.
func (h *Handler) releaseQuotaCooldownForEndpoint(ctx context.Context, auth *coreauth.Auth, fence string, ep quotaUsageEndpoint, status int, body []byte) bool {
	if h == nil || h.authManager == nil || auth == nil {
		return false
	}
	if status != http.StatusOK || !strings.EqualFold(strings.TrimSpace(auth.Provider), ep.Provider) {
		return false
	}
	entry := log.WithFields(log.Fields{"auth_index": auth.Index, "provider": ep.Provider})
	if fence == "" {
		entry.Debug("quota cooldown release skipped: no active quota cooldown before request")
		return false
	}
	if !ep.HasHeadroom(body) {
		entry.Debug("quota cooldown release skipped: headroom not proven")
		return false
	}
	current, ok := h.authManager.GetByID(auth.ID)
	if !ok {
		return false
	}
	if quotaCooldownFingerprint(current, time.Now()) != fence {
		entry.Debug("quota cooldown release skipped: cooldown state changed during request")
		return false
	}
	_, models, errReset := h.authManager.ResetQuota(ctx, auth.ID)
	if errReset != nil {
		entry.WithError(errReset).Warn("failed to release quota cooldown after usage check")
		return false
	}
	entry.WithField("models", models).Info("released quota cooldown after usage endpoint reported headroom")
	return true
}

func parseUsageObject(body []byte) (map[string]any, bool) {
	var root map[string]any
	if errUnmarshal := json.Unmarshal(body, &root); errUnmarshal != nil || root == nil {
		return nil, false
	}
	return root, true
}

// usagePercent reads an optional percent field. present is false when the key
// is absent or null; ok is false when it is present with a non-numeric type.
func usagePercent(obj map[string]any, key string) (value float64, present, ok bool) {
	raw, exists := obj[key]
	if !exists || raw == nil {
		return 0, false, true
	}
	num, isNum := raw.(float64)
	if !isNum {
		return 0, true, false
	}
	return num, true, true
}

func claudeUsageHasHeadroom(body []byte) bool {
	root, ok := parseUsageObject(body)
	if !ok {
		return false
	}
	seen := false
	for key, raw := range root {
		if key == "extra_usage" {
			continue
		}
		window, isObj := raw.(map[string]any)
		if !isObj {
			if _, known := claudeUsageWindowKeys[key]; known && raw != nil {
				return false
			}
			continue
		}
		pct, present, valid := usagePercent(window, "utilization")
		if !valid {
			return false
		}
		if !present {
			continue
		}
		if pct < 0 || pct >= 100 {
			return false
		}
		seen = true
	}
	return seen
}

func codexUsageHasHeadroom(body []byte) bool {
	root, ok := parseUsageObject(body)
	if !ok {
		return false
	}
	rateLimit, isObj := root["rate_limit"].(map[string]any)
	if !isObj || !codexRateLimitHasHeadroom(rateLimit) {
		return false
	}
	rawExtra, exists := root["additional_rate_limits"]
	if !exists || rawExtra == nil {
		return true
	}
	items, isArr := rawExtra.([]any)
	if !isArr {
		return false
	}
	for _, rawItem := range items {
		item, isItemObj := rawItem.(map[string]any)
		if !isItemObj {
			return false
		}
		rawLimit, hasLimit := item["rate_limit"]
		if !hasLimit || rawLimit == nil {
			continue
		}
		limit, isLimitObj := rawLimit.(map[string]any)
		if !isLimitObj || !codexRateLimitHasHeadroom(limit) {
			return false
		}
	}
	return true
}

func codexRateLimitHasHeadroom(rateLimit map[string]any) bool {
	reached, isBool := rateLimit["limit_reached"].(bool)
	if !isBool || reached {
		return false
	}
	if rawAllowed, exists := rateLimit["allowed"]; exists {
		allowed, isAllowedBool := rawAllowed.(bool)
		if !isAllowedBool || !allowed {
			return false
		}
	}
	for _, key := range []string{"primary_window", "secondary_window"} {
		raw, exists := rateLimit[key]
		if !exists || raw == nil {
			continue
		}
		window, isObj := raw.(map[string]any)
		if !isObj {
			return false
		}
		pct, present, valid := usagePercent(window, "used_percent")
		if !valid {
			return false
		}
		if present && (pct < 0 || pct >= 100) {
			return false
		}
	}
	return true
}
