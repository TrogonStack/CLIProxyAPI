package claude

import (
	"github.com/gin-gonic/gin"
)

// ModelsForRequest returns the models visible to the request's client key.
func (h *ClaudeCodeAPIHandler) ModelsForRequest(c *gin.Context) []map[string]any {
	return h.AvailableModelsForRequest(c, "claude")
}
