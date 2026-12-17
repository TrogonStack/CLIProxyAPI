package access

import (
	"sort"
	"strings"

	"github.com/gin-gonic/gin"
)

// AllowedEmailsContextKey is the gin context key under which the compiled account
// email restriction of the authenticated principal (*EmailBinding) is stored.
const AllowedEmailsContextKey = "accessAllowedEmails"

// EmailBinding is a compiled, immutable account email restriction. It is built once when
// the configuration is loaded and shared by every request of the key, so matching a
// credential costs map lookups only. A nil *EmailBinding means "no email restriction";
// a non-nil binding that holds nothing matches no credential (fail closed).
type EmailBinding struct {
	domains map[string]struct{}
	equals  map[string]struct{}
}

// NewEmailBinding compiles domains and full addresses, trimmed and lowercased. Blank items
// are ignored. It returns nil when both lists are empty.
func NewEmailBinding(domains, equals []string) *EmailBinding {
	if len(domains) == 0 && len(equals) == 0 {
		return nil
	}
	b := &EmailBinding{domains: make(map[string]struct{}, len(domains)), equals: make(map[string]struct{}, len(equals))}
	for _, domain := range domains {
		if d := strings.ToLower(strings.TrimSpace(domain)); d != "" && !strings.Contains(d, "@") {
			b.domains[d] = struct{}{}
		}
	}
	for _, address := range equals {
		if a := strings.ToLower(strings.TrimSpace(address)); a != "" {
			b.equals[a] = struct{}{}
		}
	}
	return b
}

// DenyAllEmails returns a binding that matches no credential.
func DenyAllEmails() *EmailBinding { return &EmailBinding{} }

// Matches reports whether the account email is allowed. An empty email never matches.
func (b *EmailBinding) Matches(email string) bool {
	if b == nil || email == "" {
		return false
	}
	email = strings.ToLower(strings.TrimSpace(email))
	if _, ok := b.equals[email]; ok {
		return true
	}
	at := strings.LastIndexByte(email, '@')
	if at <= 0 {
		return false
	}
	_, ok := b.domains[email[at+1:]]
	return ok
}

// Equal reports whether two bindings hold the same matchers. Nil equals nil only.
func (b *EmailBinding) Equal(other *EmailBinding) bool {
	if b == nil || other == nil {
		return b == other
	}
	return sameKeys(b.domains, other.domains) && sameKeys(b.equals, other.equals)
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
