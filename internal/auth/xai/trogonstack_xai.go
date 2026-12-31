package xai

import (
	"fmt"

	"github.com/MoeForge/moego/ojson"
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
