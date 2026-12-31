package handlers

import (
	"github.com/gin-gonic/gin"
	sdkaccess "github.com/router-for-me/CLIProxyAPI/v8/sdk/access"
	"golang.org/x/net/context"
)

// AllowedAuthsFromContext returns the credential restriction of the authenticated
// client key carried by the gin context in ctx. Empty means unrestricted.
func AllowedAuthsFromContext(ctx context.Context) []string {
	if ctx == nil {
		return nil
	}
	ginCtx, ok := ctx.Value("gin").(*gin.Context)
	if !ok || ginCtx == nil {
		return nil
	}
	return allowedAuthsFromGin(ginCtx)
}

// AllowedEmailsFromContext returns the compiled account email restriction of the
// authenticated client key carried by the gin context in ctx, or nil.
func AllowedEmailsFromContext(ctx context.Context) *sdkaccess.EmailBinding {
	if ctx == nil {
		return nil
	}
	ginCtx, ok := ctx.Value("gin").(*gin.Context)
	if !ok || ginCtx == nil {
		return nil
	}
	return sdkaccess.AllowedEmailsFromGin(ginCtx)
}

func allowedAuthsFromGin(c *gin.Context) []string { return sdkaccess.AllowedAuthsFromGin(c) }
