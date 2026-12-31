package claude

import (
	"context"
	"fmt"

	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/codex"
)

// decodeRefreshReceipt rebuilds the tokens a successful refresh saved, for
// replicas that lost the claim.
func decodeRefreshReceipt(value ojson.Result) (*ClaudeTokenData, error) {
	if !value.IsObject() || value.Get("access_token").String() == "" || value.Get("expired").String() == "" {
		return nil, fmt.Errorf("invalid refresh receipt")
	}
	return &ClaudeTokenData{
		AccessToken:      value.Get("access_token").String(),
		RefreshToken:     value.Get("refresh_token").String(),
		Email:            value.Get("email").String(),
		AccountUUID:      value.Get("account_uuid").String(),
		OrganizationUUID: value.Get("organization_uuid").String(),
		OrganizationName: value.Get("organization_name").String(),
		OrganizationType: value.Get("organization_type").String(),
		RateLimitTier:    value.Get("rate_limit_tier").String(),
		Expire:           value.Get("expired").String(),
	}, nil
}

// refreshTokensJournaled refreshes as upstream does unless the store bound a journal.
// With one, the grant is claimed first and never replayed after a lost response.
func (o *ClaudeAuth) refreshTokensJournaled(ctx context.Context, refreshToken string) (*ClaudeTokenData, error) {
	journal, journaled := codex.RefreshJournalFromContext(ctx)
	if !journaled {
		return o.refreshTokensSingleFlight(ctx, refreshToken)
	}
	return codex.JournalRefresh(ctx, journal, ClientID, refreshToken, func() (*ClaudeTokenData, error) {
		tokenData, errRefresh := o.refreshTokensSingleFlight(ctx, refreshToken)
		return tokenData, codex.QualifyRefreshOutcome("response", errRefresh)
	}, decodeRefreshReceipt)
}
