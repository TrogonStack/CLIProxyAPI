package management

import (
	"errors"
	"fmt"
	"strings"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

type apiKeyItem struct {
	entry config.APIKeyEntry
	plain bool
}

// parseAPIKeyItems reads the body GetAPIKeys writes: a bare array, {"items": [...]} or the {"api-keys": [...]} object GetAPIKeys
// returns,
// whose elements are plain key strings or {key, auths} objects.
func parseAPIKeyItems(data []byte) ([]apiKeyItem, error) {
	var raws []json.RawMessage
	if err := json.Unmarshal(data, &raws); err != nil {
		// Pointers tell an absent field (invalid) from a present empty array (clear the list).
		var obj struct {
			Items   *[]json.RawMessage `json:"items"`
			APIKeys *[]json.RawMessage `json:"api-keys"`
		}
		if err2 := json.Unmarshal(data, &obj); err2 != nil {
			return nil, errors.New("invalid body")
		}
		switch {
		case obj.Items != nil:
			raws = *obj.Items
		case obj.APIKeys != nil:
			raws = *obj.APIKeys
		default:
			return nil, errors.New("invalid body")
		}
	}
	items := make([]apiKeyItem, 0, len(raws))
	for i, raw := range raws {
		var entry config.APIKeyEntry
		if err := json.Unmarshal(raw, &entry); err != nil {
			return nil, fmt.Errorf("api-keys[%d]: %w", i, err)
		}
		items = append(items, apiKeyItem{entry: entry, plain: strings.HasPrefix(strings.TrimSpace(string(raw)), `"`)})
	}
	return items, nil
}

// rejectInvalidAPIKeys answers 400 when the proposed key list is not a valid config,
// for example because it lists a key twice.
func rejectInvalidAPIKeys(c *gin.Context, proposed *config.SDKConfig) bool {
	if err := proposed.ValidateAPIKeys(); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return true
	}
	return false
}
