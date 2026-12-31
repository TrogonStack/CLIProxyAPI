package auth

import (
	"context"
	"net/http"
)

// refuseBoundKeyInHome refuses a key bound to specific credentials. Home chooses the
// credential on its own side and cannot enforce the binding, so such a key must not
// be dispatched.
func refuseBoundKeyInHome(ctx context.Context, metadata map[string]any) error {
	if allowedAuthsForRequest(ctx, metadata) == nil {
		return nil
	}
	return &Error{
		Code:       "api_key_auth_binding_unsupported",
		Message:    "api key credential binding is not supported in home mode",
		HTTPStatus: http.StatusForbidden,
	}
}
