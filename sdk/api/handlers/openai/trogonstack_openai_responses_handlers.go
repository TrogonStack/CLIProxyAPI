package openai

import (
	"github.com/gin-gonic/gin"
)

// ModelsForRequest returns the models visible to the request's client key.
func (h *OpenAIResponsesAPIHandler) ModelsForRequest(c *gin.Context) []map[string]any {
	return h.AvailableModelsForRequest(c, "openai")
}

// A failure after the stream has started is reported as response.failed for
// every client, as the OpenAI Responses API does; clients that only parse the
// terminal events (Codex) otherwise ignore it and see a bare disconnect.
const (
	streamFailureEvent   = "response.failed"
	reportsStreamFailure = streamFailureEvent == "response.failed"
)
