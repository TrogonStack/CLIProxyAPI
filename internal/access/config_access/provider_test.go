package configaccess

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	sdkaccess "github.com/router-for-me/CLIProxyAPI/v8/sdk/access"
	sdkconfig "github.com/router-for-me/CLIProxyAPI/v8/sdk/config"
)

func authenticate(t *testing.T, p *provider, key string) ([]string, bool) {
	t.Helper()
	req := httptest.NewRequest("GET", "/v1/models", nil)
	req.Header.Set("Authorization", "Bearer "+key)
	result, authErr := p.Authenticate(context.Background(), req)
	if authErr != nil {
		return nil, false
	}
	return result.AllowedAuths, true
}

func TestProviderReturnsAllowedAuthsForBoundKey(t *testing.T) {
	p := newProvider("", normalizeKeys([]sdkconfig.APIKeyEntry{
		{Key: "plain"},
		{Key: " personal ", Auths: []string{" codex-personal.json ", "", "claude-personal.json"}},
	}))
	if auths, ok := authenticate(t, p, "plain"); !ok || len(auths) != 0 {
		t.Fatalf("plain key: auths=%v ok=%v, want unrestricted", auths, ok)
	}
	auths, ok := authenticate(t, p, "personal")
	if !ok {
		t.Fatal("bound key rejected")
	}
	if want := []string{"codex-personal.json", "claude-personal.json"}; !reflect.DeepEqual(auths, want) {
		t.Fatalf("auths = %v, want %v", auths, want)
	}
	if _, ok = authenticate(t, p, "unknown"); ok {
		t.Fatal("unknown key accepted")
	}
}

func TestProviderDuplicateKeyFailsClosed(t *testing.T) {
	for name, tc := range map[string]struct {
		keys []sdkconfig.APIKeyEntry
		want []string
	}{
		"plain before bound": {[]sdkconfig.APIKeyEntry{{Key: "dup"}, {Key: "dup", Auths: []string{"a.json"}}}, []string{"a.json"}},
		"bound before plain": {[]sdkconfig.APIKeyEntry{{Key: "dup", Auths: []string{"a.json"}}, {Key: "dup"}}, []string{"a.json"}},
		"two bound overlap":  {[]sdkconfig.APIKeyEntry{{Key: "dup", Auths: []string{"a.json", "b.json"}}, {Key: "dup", Auths: []string{"b.json", "c.json"}}}, []string{"b.json"}},
		"two bound disjoint": {[]sdkconfig.APIKeyEntry{{Key: "dup", Auths: []string{"a.json"}}, {Key: "dup", Auths: []string{"b.json"}}}, []string{blockedAuthRef}},
	} {
		t.Run(name, func(t *testing.T) {
			p := newProvider("", normalizeKeys(tc.keys))
			auths, ok := authenticate(t, p, "dup")
			if !ok || !reflect.DeepEqual(auths, tc.want) {
				t.Fatalf("auths=%v ok=%v, want %v", auths, ok, tc.want)
			}
		})
	}
}

func TestProviderBoundEntryWithOnlyBlankRefsStaysBound(t *testing.T) {
	p := newProvider("", normalizeKeys([]sdkconfig.APIKeyEntry{{Key: "k", Auths: []string{"", "  "}}}))
	auths, ok := authenticate(t, p, "k")
	if !ok || len(auths) == 0 {
		t.Fatalf("auths=%v ok=%v, want a non-empty restriction that matches nothing", auths, ok)
	}
	for _, ref := range auths {
		if strings.TrimSpace(ref) != "" {
			t.Fatalf("restriction %v must not name any credential", auths)
		}
	}
}

func TestProviderAllowedAuthsAcceptedFromEveryKeySource(t *testing.T) {
	p := newProvider("", normalizeKeys([]sdkconfig.APIKeyEntry{{Key: "k", Auths: []string{"a.json"}}}))
	for name, set := range map[string]func(r *http.Request){
		"x-api-key":      func(r *http.Request) { r.Header.Set("X-Api-Key", "k") },
		"x-goog-api-key": func(r *http.Request) { r.Header.Set("X-Goog-Api-Key", "k") },
	} {
		req := httptest.NewRequest("GET", "/v1/models", nil)
		set(req)
		result, authErr := p.Authenticate(context.Background(), req)
		if authErr != nil || !reflect.DeepEqual(result.AllowedAuths, []string{"a.json"}) {
			t.Fatalf("%s: result=%v err=%v", name, result, authErr)
		}
	}
}

func authenticateResult(t *testing.T, p *provider, key string) *sdkaccess.Result {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	req.Header.Set("Authorization", "Bearer "+key)
	result, err := p.Authenticate(context.Background(), req)
	if err != nil {
		t.Fatalf("authenticate %q: %v", key, err)
	}
	return result
}

func TestProviderCompilesEmailBindingOnce(t *testing.T) {
	p := newProvider("", normalizeKeys([]sdkconfig.APIKeyEntry{
		{Key: "team", Auths: []string{"claude-team.json"}, Emails: []sdkconfig.EmailMatcher{{Domain: "Example.com"}, {Equals: "Someone@example.org"}}},
		{Key: "plain"},
	}))
	first, second := authenticateResult(t, p, "team"), authenticateResult(t, p, "team")
	if first.AllowedEmails == nil || first.AllowedEmails != second.AllowedEmails {
		t.Fatal("the compiled binding must be shared across requests")
	}
	if !first.AllowedEmails.Matches("codex", "a+b@example.com") || !first.AllowedEmails.Matches("codex", "someone@example.org") || first.AllowedEmails.Matches("codex", "a@sub.example.com") {
		t.Fatal("compiled binding does not match as configured")
	}
	if got := first.AllowedAuths; !reflect.DeepEqual(got, []string{"claude-team.json"}) {
		t.Fatalf("AllowedAuths = %v", got)
	}
	if plain := authenticateResult(t, p, "plain"); plain.AllowedEmails != nil || len(plain.AllowedAuths) != 0 {
		t.Fatal("plain key must stay unrestricted")
	}
}

func TestProviderEmailsOnlyKeyIsBoundAndMalformedFailsClosed(t *testing.T) {
	p := newProvider("", normalizeKeys([]sdkconfig.APIKeyEntry{
		{Key: "emails-only", Emails: []sdkconfig.EmailMatcher{{Domain: "example.com"}}},
		{Key: "broken", Emails: []sdkconfig.EmailMatcher{{Domain: "a@example.com"}, {}}},
	}))
	if r := authenticateResult(t, p, "emails-only"); len(r.AllowedAuths) != 0 || r.AllowedEmails == nil {
		t.Fatalf("emails-only key = %#v", r)
	}
	broken := authenticateResult(t, p, "broken")
	if broken.AllowedEmails == nil || broken.AllowedEmails.Matches("codex", "a@example.com") {
		t.Fatal("a key whose matchers are all malformed must stay bound to nothing")
	}
}

func TestProviderBlankDomainFallsBackToEquals(t *testing.T) {
	p := newProvider("", normalizeKeys([]sdkconfig.APIKeyEntry{
		{Key: "exact", Emails: []sdkconfig.EmailMatcher{{Domain: " ", Equals: "someone@example.org"}}},
	}))
	if r := authenticateResult(t, p, "exact"); r.AllowedEmails == nil || !r.AllowedEmails.Matches("codex", "someone@example.org") {
		t.Fatal("a blank domain must not hide the exact address")
	}
}

func TestProviderDuplicateKeyWithEmailsFailsClosed(t *testing.T) {
	bound := sdkconfig.APIKeyEntry{Key: "dup", Emails: []sdkconfig.EmailMatcher{{Domain: "example.com"}}}
	p := newProvider("", normalizeKeys([]sdkconfig.APIKeyEntry{{Key: "dup"}, bound}))
	if r := authenticateResult(t, p, "dup"); r.AllowedEmails == nil || !r.AllowedEmails.Matches("codex", "a@example.com") {
		t.Fatal("a bound copy must outweigh an unrestricted one")
	}
	p = newProvider("", normalizeKeys([]sdkconfig.APIKeyEntry{bound, {Key: "dup", Auths: []string{"a.json"}}}))
	r := authenticateResult(t, p, "dup")
	if r.AllowedEmails != nil || !reflect.DeepEqual(r.AllowedAuths, []string{blockedAuthRef}) {
		t.Fatalf("two bound copies must fail closed, got %#v", r)
	}
}

func TestProviderCompilesEmailProviders(t *testing.T) {
	p := newProvider("", normalizeKeys([]sdkconfig.APIKeyEntry{
		{Key: "scoped", Emails: []sdkconfig.EmailMatcher{{Domain: "example.com", Providers: []string{"Codex"}}}},
		{Key: "blank", Emails: []sdkconfig.EmailMatcher{{Domain: "example.com", Providers: []string{" "}}}},
	}))
	scoped := authenticateResult(t, p, "scoped").AllowedEmails
	if !scoped.Matches("codex", "a@example.com") || scoped.Matches("claude", "a@example.com") {
		t.Fatal("providers must scope the compiled binding")
	}
	blank := authenticateResult(t, p, "blank").AllowedEmails
	if blank == nil || blank.Matches("codex", "a@example.com") {
		t.Fatal("a malformed matcher must fail closed")
	}
}
