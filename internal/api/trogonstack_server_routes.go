package api

import (
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/turncost"
	sdkaccess "github.com/router-for-me/CLIProxyAPI/v8/sdk/access"
)

// availableModelInfosForRequest lists model metadata visible to the request's client key.
func (s *Server) availableModelInfosForRequest(c *gin.Context) []*registry.ModelInfo {
	modelRegistry := registry.GetGlobalRegistry()
	refs := sdkaccess.AllowedAuthsFromGin(c)
	emails := sdkaccess.AllowedEmailsFromGin(c)
	if len(refs) == 0 && emails == nil {
		return modelRegistry.GetAvailableModelInfos()
	}
	if s == nil || s.handlers == nil || s.handlers.AuthManager == nil {
		return nil
	}
	return modelRegistry.GetAvailableModelInfosForClients(s.handlers.AuthManager.AllowedAuthIDsFor(refs, emails))
}

// turnCostScope limits the turn-cost endpoint to turns served by the credentials a bound
// client key may use. Turns outside the binding read as pending, and Home mode, which
// cannot enforce a binding, exposes none of them.
func (s *Server) turnCostScope(c *gin.Context) turncost.Scope {
	refs := sdkaccess.AllowedAuthsFromGin(c)
	emails := sdkaccess.AllowedEmailsFromGin(c)
	if len(refs) == 0 && emails == nil {
		return nil
	}
	if s == nil || s.handlers == nil || s.handlers.AuthManager == nil || s.handlers.AuthManager.HomeEnabled() {
		return turncost.AuthIDScope(nil)
	}
	return turncost.AuthIDScope(s.handlers.AuthManager.AllowedAuthIDsFor(refs, emails))
}
