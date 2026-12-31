package diff

import (
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

func TestAPIKeyEntriesEqualComparesEmails(t *testing.T) {
	base := []config.APIKeyEntry{{Key: "k", Emails: []config.EmailMatcher{{Domain: "example.com"}}}}
	same := []config.APIKeyEntry{{Key: "k", Emails: []config.EmailMatcher{{Domain: "example.com"}}}}
	changed := []config.APIKeyEntry{{Key: "k", Emails: []config.EmailMatcher{{Domain: "example.org"}}}}
	dropped := []config.APIKeyEntry{{Key: "k"}}
	if !apiKeyEntriesEqual(base, same) {
		t.Fatal("identical email bindings must be equal")
	}
	if apiKeyEntriesEqual(base, changed) || apiKeyEntriesEqual(base, dropped) {
		t.Fatal("a changed or dropped email binding must be seen as a config change")
	}
}

func TestAPIKeyEntriesEqualComparesEmailProviders(t *testing.T) {
	base := []config.APIKeyEntry{{Key: "k", Emails: []config.EmailMatcher{{Domain: "example.com", Providers: []string{"codex"}}}}}
	same := []config.APIKeyEntry{{Key: "k", Emails: []config.EmailMatcher{{Domain: "example.com", Providers: []string{"codex"}}}}}
	changed := []config.APIKeyEntry{{Key: "k", Emails: []config.EmailMatcher{{Domain: "example.com", Providers: []string{"xai"}}}}}
	widened := []config.APIKeyEntry{{Key: "k", Emails: []config.EmailMatcher{{Domain: "example.com"}}}}
	if !apiKeyEntriesEqual(base, same) {
		t.Fatal("identical providers must be equal")
	}
	if apiKeyEntriesEqual(base, changed) || apiKeyEntriesEqual(base, widened) {
		t.Fatal("a providers change must be seen as a config change")
	}
}
