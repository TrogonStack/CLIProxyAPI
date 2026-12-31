package api

import (
	"github.com/gin-gonic/gin"
	sdkaccess "github.com/router-for-me/CLIProxyAPI/v8/sdk/access"
)

// setKeyBinding records the credentials the client key is restricted to, if any.
func setKeyBinding(c *gin.Context, auths []string, emails *sdkaccess.EmailBinding) {
	if len(auths) > 0 {
		c.Set(sdkaccess.AllowedAuthsContextKey, auths)
	}
	if emails != nil {
		c.Set(sdkaccess.AllowedEmailsContextKey, emails)
	}
}
