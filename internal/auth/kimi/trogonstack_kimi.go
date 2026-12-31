package kimi

import (
	"context"
	"fmt"
	"time"

	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/codex"
)

// kimiRefreshReceipt is what a successful refresh saves. Kimi reports expiry as
// a Unix time, and the journal reads value.expired as RFC 3339, so the receipt
// carries both.
type kimiRefreshReceipt struct {
	KimiTokenData
	Expired string `json:"expired"`
}

func newKimiRefreshReceipt(tokenData *KimiTokenData) *kimiRefreshReceipt {
	receipt := &kimiRefreshReceipt{KimiTokenData: *tokenData}
	if tokenData.ExpiresAt > 0 {
		receipt.Expired = time.Unix(tokenData.ExpiresAt, 0).UTC().Format(time.RFC3339)
	}
	return receipt
}

// decodeKimiRefreshReceipt rebuilds the tokens a successful refresh saved, for
// replicas that lost the claim.
func decodeKimiRefreshReceipt(value ojson.Result) (*kimiRefreshReceipt, error) {
	if !value.IsObject() || value.Get("access_token").String() == "" || value.Get("expired").String() == "" {
		return nil, fmt.Errorf("invalid refresh receipt")
	}
	return &kimiRefreshReceipt{
		KimiTokenData: KimiTokenData{
			AccessToken:  value.Get("access_token").String(),
			RefreshToken: value.Get("refresh_token").String(),
			TokenType:    value.Get("token_type").String(),
			ExpiresAt:    value.Get("expires_at").Int(),
			Scope:        value.Get("scope").String(),
		},
		Expired: value.Get("expired").String(),
	}, nil
}

// refreshTokenJournaled refreshes as upstream does unless the store bound a journal.
// With one, the grant is claimed first and never replayed after a lost response.
func (c *DeviceFlowClient) refreshTokenJournaled(ctx context.Context, refreshToken string) (*KimiTokenData, error) {
	journal, journaled := codex.RefreshJournalFromContext(ctx)
	if !journaled {
		return c.refreshTokenSingleFlight(ctx, refreshToken)
	}
	receipt, errRefresh := codex.JournalRefresh(ctx, journal, kimiClientID, refreshToken, func() (*kimiRefreshReceipt, error) {
		tokenData, errSend := c.refreshTokenSingleFlight(ctx, refreshToken)
		if errSend = codex.QualifyRefreshOutcome("response", errSend); errSend != nil {
			return nil, errSend
		}
		return newKimiRefreshReceipt(tokenData), nil
	}, decodeKimiRefreshReceipt)
	if errRefresh != nil {
		return nil, errRefresh
	}
	return &receipt.KimiTokenData, nil
}
