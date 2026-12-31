package helps

import "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"

// noteTurn takes the Codex turn from the request body. WebSocket frames carry their
// own turn id; the handshake header only names the first turn.
func (r *UsageReporter) noteTurn(payload []byte) {
	if turnID := usage.TurnIDFromRequestBody(payload); turnID != "" {
		r.turnID = turnID
	}
	if threadID := usage.ThreadIDFromRequestBody(payload); threadID != "" {
		r.threadID = threadID
	}
}
