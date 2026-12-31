package executor

import cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"

// Providers whose refresh grants stay valid after use declare so here; a second
// replica sending the same grant is harmless, so they take no journal claim.
// Antigravity takes a short lease so one replica refreshes it. Every executor
// that declares nothing is treated as single-use.

// GrantPolicy declares that Antigravity grants are reusable and refreshed under a lease.
func (e *AntigravityExecutor) GrantPolicy() cliproxyauth.GrantPolicy {
	return cliproxyauth.RefreshLease
}

// GrantPolicy declares that Devin grants are reusable.
func (e *DevinExecutor) GrantPolicy() cliproxyauth.GrantPolicy { return cliproxyauth.RefreshNone }

// GrantPolicy declares that Meta grants are reusable.
func (e *MetaExecutor) GrantPolicy() cliproxyauth.GrantPolicy { return cliproxyauth.RefreshNone }

// GrantPolicy declares that Vertex credentials are reusable.
func (e *GeminiVertexExecutor) GrantPolicy() cliproxyauth.GrantPolicy {
	return cliproxyauth.RefreshNone
}
