package diff

import (
	"fmt"
	"reflect"
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

func apiKeyEntriesEqual(a, b []config.APIKeyEntry) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if strings.TrimSpace(a[i].Key) != strings.TrimSpace(b[i].Key) {
			return false
		}
		if !reflect.DeepEqual(trimStrings(a[i].Auths), trimStrings(b[i].Auths)) {
			return false
		}
		if !reflect.DeepEqual(a[i].Emails, b[i].Emails) {
			return false
		}
	}
	return true
}

// appendForkConfigChanges describes changes to the settings only this fork has.
func appendForkConfigChanges(changes []string, oldCfg, newCfg *config.Config) []string {
	if oldCfg.QuotaUsageCheckInterval != newCfg.QuotaUsageCheckInterval {
		changes = append(changes, fmt.Sprintf("quota-usage-check-interval: %q -> %q", oldCfg.QuotaUsageCheckInterval, newCfg.QuotaUsageCheckInterval))
	}
	return changes
}
