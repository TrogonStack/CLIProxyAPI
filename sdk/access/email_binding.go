package access

import (
	"sort"
	"strings"

	"github.com/gin-gonic/gin"
)

// AllowedEmailsContextKey is the gin context key under which the compiled account
// email restriction of the authenticated principal (*EmailBinding) is stored.
const AllowedEmailsContextKey = "accessAllowedEmails"

// EmailRule is one email matcher before compilation. Exactly one of Domain or Equals is
// used (Domain wins when both are set). Providers limits the rule to credentials of those
// providers; empty means any provider.
type EmailRule struct {
	Domain    string
	Equals    string
	Providers []string
}

// providerSet is the set of providers a matcher applies to. nil means any provider.
type providerSet map[string]struct{}

func (p providerSet) allows(provider string) bool {
	if p == nil {
		return true
	}
	_, ok := p[provider]
	return ok
}

func (p providerSet) equal(other providerSet) bool {
	if (p == nil) != (other == nil) {
		return false
	}
	return sameKeys(p, other)
}

// EmailBinding is a compiled, immutable account email restriction. It is built once when
// the configuration is loaded and shared by every request of the key, so matching a
// credential costs map lookups only. A nil *EmailBinding means "no email restriction";
// a non-nil binding that holds nothing matches no credential (fail closed).
type EmailBinding struct {
	domains map[string]providerSet
	equals  map[string]providerSet
}

// NewEmailBinding compiles domains and full addresses that apply to any provider, trimmed
// and lowercased. Blank items are ignored. It returns nil when both lists are empty.
func NewEmailBinding(domains, equals []string) *EmailBinding {
	rules := make([]EmailRule, 0, len(domains)+len(equals))
	for _, d := range domains {
		rules = append(rules, EmailRule{Domain: d})
	}
	for _, e := range equals {
		rules = append(rules, EmailRule{Equals: e})
	}
	return NewEmailBindingFromRules(rules)
}

// NewEmailBindingFromRules compiles rules, trimmed and lowercased. Blank matchers are
// ignored and blank providers are dropped (a list of only blanks matches no provider). Rules naming the same domain or address are
// merged: any rule without providers makes the matcher apply to every provider, otherwise
// the providers are unioned. It returns nil when there are no rules.
func NewEmailBindingFromRules(rules []EmailRule) *EmailBinding {
	if len(rules) == 0 {
		return nil
	}
	b := &EmailBinding{domains: map[string]providerSet{}, equals: map[string]providerSet{}}
	for _, rule := range rules {
		providers := compileProviders(rule.Providers)
		if d := strings.ToLower(strings.TrimSpace(rule.Domain)); d != "" {
			if !strings.Contains(d, "@") {
				mergeRule(b.domains, d, providers)
			}
			continue
		}
		if a := strings.ToLower(strings.TrimSpace(rule.Equals)); a != "" {
			mergeRule(b.equals, a, providers)
		}
	}
	return b
}

// compileProviders returns nil (any provider) only for an omitted list. A list whose
// entries are all blank compiles to an empty set, which matches no provider, so a
// restriction never widens to every provider.
func compileProviders(list []string) providerSet {
	if len(list) == 0 {
		return nil
	}
	set := make(providerSet, len(list))
	for _, provider := range list {
		if p := strings.ToLower(strings.TrimSpace(provider)); p != "" {
			set[p] = struct{}{}
		}
	}
	return set
}

func mergeRule(target map[string]providerSet, key string, providers providerSet) {
	existing, seen := target[key]
	switch {
	case !seen:
		target[key] = providers
	case existing == nil || providers == nil:
		target[key] = nil
	default:
		for p := range providers {
			existing[p] = struct{}{}
		}
	}
}

// DenyAllEmails returns a binding that matches no credential.
func DenyAllEmails() *EmailBinding { return &EmailBinding{} }

// Matches reports whether a credential of the given provider with the given account email
// is allowed. An empty email never matches. The provider is compared trimmed and
// lowercased; a matcher without providers accepts any provider.
func (b *EmailBinding) Matches(provider, email string) bool {
	if b == nil || email == "" {
		return false
	}
	provider = strings.ToLower(strings.TrimSpace(provider))
	email = strings.ToLower(strings.TrimSpace(email))
	if set, ok := b.equals[email]; ok && set.allows(provider) {
		return true
	}
	at := strings.LastIndexByte(email, '@')
	if at <= 0 {
		return false
	}
	set, ok := b.domains[email[at+1:]]
	return ok && set.allows(provider)
}

// Equal reports whether two bindings hold the same matchers and providers. Nil equals nil only.
func (b *EmailBinding) Equal(other *EmailBinding) bool {
	if b == nil || other == nil {
		return b == other
	}
	return sameRules(b.domains, other.domains) && sameRules(b.equals, other.equals)
}

func sameRules(a, b map[string]providerSet) bool {
	if len(a) != len(b) {
		return false
	}
	for k, set := range a {
		other, ok := b[k]
		if !ok || !set.equal(other) {
			return false
		}
	}
	return true
}

func sameKeys(a, b map[string]struct{}) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if _, ok := b[k]; !ok {
			return false
		}
	}
	return true
}

// Domains and Addresses list the compiled matchers in sorted order.
func (b *EmailBinding) Domains() []string   { return sortedKeys(b, true) }
func (b *EmailBinding) Addresses() []string { return sortedKeys(b, false) }

func sortedKeys(b *EmailBinding, domains bool) []string {
	if b == nil {
		return nil
	}
	set := b.equals
	if domains {
		set = b.domains
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// AllowedEmailsFromGin returns the compiled email restriction recorded for the
// authenticated request, or nil when there is none. A value of an unexpected type fails
// closed as a binding that matches nothing.
func AllowedEmailsFromGin(c *gin.Context) *EmailBinding {
	if c == nil {
		return nil
	}
	value, exists := c.Get(AllowedEmailsContextKey)
	if !exists || value == nil {
		return nil
	}
	binding, ok := value.(*EmailBinding)
	if !ok {
		return DenyAllEmails()
	}
	return binding
}

// RestrictedFromGin reports whether the authenticated request is bound to credentials
// by IDs, file names or account emails.
func RestrictedFromGin(c *gin.Context) bool {
	return len(AllowedAuthsFromGin(c)) > 0 || AllowedEmailsFromGin(c) != nil
}
