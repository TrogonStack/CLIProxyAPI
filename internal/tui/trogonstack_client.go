package tui

import (
	"fmt"

	"github.com/MoeForge/moego/json"
)

// apiKeyItems reads an api-keys list whose entries are plain strings or {key, auths}
// mappings. It returns the key values and the mapping entries by key, so a write can
// keep the credential binding of keys it did not remove.
func apiKeyItems(v any) ([]string, map[string]any, error) {
	if v == nil {
		return nil, nil, nil
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, nil, err
	}
	var items []any
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, nil, err
	}
	keys := make([]string, 0, len(items))
	bindings := make(map[string]any)
	for _, item := range items {
		switch entry := item.(type) {
		case string:
			keys = append(keys, entry)
		case map[string]any:
			key, _ := entry["key"].(string)
			keys = append(keys, key)
			bindings[key] = entry
		default:
			return nil, nil, fmt.Errorf("unsupported api-keys entry type %T", item)
		}
	}
	return keys, bindings, nil
}
