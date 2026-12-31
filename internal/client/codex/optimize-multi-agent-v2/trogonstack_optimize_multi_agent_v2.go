package multiagentv2

import (
	"context"

	"github.com/MoeForge/moego/ojson"
	"github.com/gin-gonic/gin"
	sdkaccess "github.com/router-for-me/CLIProxyAPI/v8/sdk/access"
)

// stripCodexSpawnAgentModels removes the "Available model overrides" section from every
// spawn_agent description and keeps the rest of the description.
func stripCodexSpawnAgentModels(doc *ojson.Doc, toolPaths []string) bool {
	changed := false
	for _, toolPath := range toolPaths {
		descriptionPath := toolPath + ".description"
		description := doc.Get(descriptionPath)
		if description.Type != ojson.String {
			continue
		}
		cleaned, _ := removeCodexSpawnAgentModelSections(description.String())
		if cleaned == description.String() {
			continue
		}
		if errSet := doc.Set(descriptionPath, cleaned); errSet != nil {
			return changed
		}
		changed = true
	}
	return changed
}

// codexAllowedClients returns the credentials a restricted client key may use, and whether
// the request is restricted at all.
func codexAllowedClients(ctx context.Context) (map[string]struct{}, bool) {
	if ctx == nil {
		return nil, false
	}
	ginCtx, ok := ctx.Value("gin").(*gin.Context)
	if !ok || ginCtx == nil {
		return nil, false
	}
	ids, restricted := sdkaccess.AllowedAuthIDsFromGin(ginCtx)
	if !restricted {
		return nil, false
	}
	set := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		set[id] = struct{}{}
	}
	return set, true
}
