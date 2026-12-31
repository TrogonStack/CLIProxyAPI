package openai

func (h *OpenAIAPIHandler) codexClientModelsResponse(clientVersion ...string) map[string]any {
	return h.codexClientModelsResponseFor(h.Models(), clientVersion...)
}
