package xai

import (
	"context"
	"fmt"

	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/codex"
)

// decodeRefreshReceipt rebuilds the tokens a successful refresh saved, for
// replicas that lost the claim.
func decodeRefreshReceipt(value ojson.Result) (*TokenData, error) {
	if !value.IsObject() || value.Get("access_token").String() == "" || value.Get("expired").String() == "" {
		return nil, fmt.Errorf("invalid refresh receipt")
	}
	return &TokenData{
		AccessToken:  value.Get("access_token").String(),
		RefreshToken: value.Get("refresh_token").String(),
		IDToken:      value.Get("id_token").String(),
		TokenType:    value.Get("token_type").String(),
		ExpiresIn:    int(value.Get("expires_in").Int()),
		Expire:       value.Get("expired").String(),
		Email:        value.Get("email").String(),
		Subject:      value.Get("sub").String(),
	}, nil
}

// refreshTokensJournaled refreshes as upstream does unless the store bound a journal.
// With one, the grant is claimed first and never replayed after a lost response.
func (a *XAIAuth) refreshTokensJournaled(ctx context.Context, refreshToken, tokenEndpoint string) (*TokenData, error) {
	journal, journaled := codex.RefreshJournalFromContext(ctx)
	if !journaled {
		return a.refreshTokensSingleFlight(ctx, refreshToken, tokenEndpoint)
	}
	return codex.JournalRefresh(ctx, journal, ClientID, refreshToken, func() (*TokenData, error) {
		tokenData, errRefresh := a.refreshTokensSingleFlight(ctx, refreshToken, tokenEndpoint)
		return tokenData, codex.QualifyRefreshOutcome("response", errRefresh)
	}, decodeRefreshReceipt)
}
