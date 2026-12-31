package openai

import (
	"context"
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/interfaces"
	sdkaccess "github.com/router-for-me/CLIProxyAPI/v8/sdk/access"
)

type turnResultContextKey struct{}

// noteTurnBinding records the credential binding a websocket frame authenticated
// with: on the gin context when the frame starts a turn, and for a caller waiting
// in authenticateBoundTurn.
func noteTurnBinding(c *gin.Context, req *http.Request, result *sdkaccess.Result, updateRequestContext bool) {
	if waiting, ok := req.Context().Value(turnResultContextKey{}).(**sdkaccess.Result); ok {
		*waiting = result
	}
	if c == nil || !updateRequestContext {
		return
	}
	if len(result.AllowedAuths) > 0 {
		c.Set(sdkaccess.AllowedAuthsContextKey, result.AllowedAuths)
	} else {
		c.Set(sdkaccess.AllowedAuthsContextKey, nil)
	}
	if result.AllowedEmails != nil {
		c.Set(sdkaccess.AllowedEmailsContextKey, result.AllowedEmails)
	} else {
		c.Set(sdkaccess.AllowedEmailsContextKey, nil)
	}
}

// turnBinding is the credential restriction a turn was dispatched under.
type turnBinding struct {
	auths  []string
	emails *sdkaccess.EmailBinding
}

// turnBindingOf snapshots the restriction on the turn goroutine; the authorizer runs
// on the executor goroutine and must not read the gin context, which is rewritten per turn.
func turnBindingOf(c *gin.Context) turnBinding {
	return turnBinding{
		auths:  append([]string(nil), sdkaccess.AllowedAuthsFromGin(c)...),
		emails: sdkaccess.AllowedEmailsFromGin(c),
	}
}

// authenticateBoundTurn authenticates one frame of a running stream. A frame of the
// same principal whose binding changed (key rebound mid-socket) is refused, since the
// stream was dispatched under bound. A different principal is left to the caller.
func (h *OpenAIResponsesAPIHandler) authenticateBoundTurn(c *gin.Context, baseReq *http.Request, payload []byte, requestModelName, boundPrincipal string, bound turnBinding) (string, *interfaces.ErrorMessage) {
	if baseReq == nil && c != nil {
		baseReq = c.Request
	}
	var result *sdkaccess.Result
	if baseReq != nil {
		baseReq = baseReq.WithContext(context.WithValue(baseReq.Context(), turnResultContextKey{}, &result))
	}
	principal, errAuth := h.authenticateResponsesWebsocketTurn(c, baseReq, payload, requestModelName, false)
	if errAuth != nil || result == nil || (principal != "" && principal != boundPrincipal) {
		return principal, errAuth
	}
	if !sameAllowedAuths(result.AllowedAuths, bound.auths) || !result.AllowedEmails.Equal(bound.emails) {
		return "", &interfaces.ErrorMessage{
			StatusCode: http.StatusUnauthorized,
			Error:      errors.New("client credential binding changed during the websocket stream; reconnect"),
		}
	}
	return principal, nil
}

// sameAllowedAuths reports whether two credential restrictions are the same set. Nil and
// empty both mean unrestricted.
func sameAllowedAuths(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	seen := make(map[string]int, len(a))
	for _, v := range a {
		seen[v]++
	}
	for _, v := range b {
		seen[v]--
		if seen[v] < 0 {
			return false
		}
	}
	return true
}
