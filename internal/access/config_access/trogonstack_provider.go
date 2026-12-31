package configaccess

import (
	sdkaccess "github.com/router-for-me/CLIProxyAPI/v8/sdk/access"
	sdkconfig "github.com/router-for-me/CLIProxyAPI/v8/sdk/config"
)

// binding is the compiled restriction of one key, built once when the provider is
// created so a request never re-parses the configuration.
type binding struct {
	auths  []string
	emails *sdkaccess.EmailBinding
}

// compileEmails compiles the email matchers of a key. A malformed matcher is skipped, and
// a key whose matchers are all malformed keeps an empty binding, so it stays bound to
// nothing instead of becoming unrestricted.
func compileEmails(matchers []sdkconfig.EmailMatcher) *sdkaccess.EmailBinding {
	if len(matchers) == 0 {
		return nil
	}
	rules := make([]sdkaccess.EmailRule, 0, len(matchers))
	for _, matcher := range matchers {
		if matcher.Validate() != nil {
			continue
		}
		rules = append(rules, sdkaccess.EmailRule{Domain: matcher.Domain, Equals: matcher.Equals, Providers: matcher.Providers})
	}
	if binding := sdkaccess.NewEmailBindingFromRules(rules); binding != nil {
		return binding
	}
	return sdkaccess.DenyAllEmails()
}

// blockedAuthRef is a restriction item that matches no credential. A bound key
// whose usable refs are all gone keeps this single item so it stays bound to
// nothing instead of becoming unrestricted.
const blockedAuthRef = " "

// intersectAuths combines the restrictions of two copies of one key. A nil list
// is unrestricted, so the other list wins; two lists keep only the shared refs.
func intersectAuths(a, b []string) []string {
	if a == nil {
		return b
	}
	if b == nil {
		return a
	}
	in := make(map[string]struct{}, len(b))
	for _, ref := range b {
		in[ref] = struct{}{}
	}
	var out []string
	for _, ref := range a {
		if _, ok := in[ref]; ok && ref != blockedAuthRef {
			out = append(out, ref)
		}
	}
	if len(out) == 0 {
		return []string{blockedAuthRef}
	}
	return out
}

// mergeEmailCopies combines two copies of one key when an email binding is involved. The
// intersection of an auths-or-emails union is not expressible as one binding, so two
// bound copies fail closed to a key bound to nothing; a bound copy still outweighs an
// unrestricted one.
func mergeEmailCopies(a, b sdkconfig.APIKeyEntry) sdkconfig.APIKeyEntry {
	switch {
	case !a.Bound() && a.Auths == nil:
		return b
	case !b.Bound() && b.Auths == nil:
		return a
	}
	return sdkconfig.APIKeyEntry{Key: a.Key, Auths: []string{blockedAuthRef}}
}
