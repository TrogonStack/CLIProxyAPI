package openai

import (
	"github.com/gin-gonic/gin"
)

// ModelsForRequest returns the models visible to the request's client key.
func (h *OpenAIResponsesAPIHandler) ModelsForRequest(c *gin.Context) []map[string]any {
	return h.AvailableModelsForRequest(c, "openai")
}
