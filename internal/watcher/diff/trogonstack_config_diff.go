package diff

import (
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
