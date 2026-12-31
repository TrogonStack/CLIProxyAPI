package auth

import (
	"context"
	"strings"

	"github.com/gin-gonic/gin"
	sdkaccess "github.com/router-for-me/CLIProxyAPI/v8/sdk/access"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

// allowedAuthsFromMetadata parses the client-key credential restriction. It returns nil
// when the request is unrestricted. A restriction that cannot be parsed fails closed by
// returning an empty, non-nil set.
func allowedAuthsFromMetadata(meta map[string]any) *authRefSet {
	if len(meta) == 0 {
		return nil
	}
	var refs []string
	if raw, ok := meta[cliproxyexecutor.AllowedAuthsMetadataKey]; ok && raw != nil {
		switch val := raw.(type) {
		case []string:
			refs = val
		case []any:
			for _, item := range val {
				ref, isString := item.(string)
				if !isString {
					return &authRefSet{}
				}
				refs = append(refs, ref)
			}
		default:
			return &authRefSet{}
		}
	}
	var emails *sdkaccess.EmailBinding
	if raw, ok := meta[cliproxyexecutor.AllowedEmailsMetadataKey]; ok && raw != nil {
		binding, isBinding := raw.(*sdkaccess.EmailBinding)
		if !isBinding {
			return &authRefSet{}
		}
		emails = binding
	}
	return newAuthRefSet(refs, emails)
}

// allowedAuthsForRequest returns the client-key credential restriction of a request. It
// reads the execution metadata first and falls back to the authenticated request carried
// by ctx, so selections made outside the regular handler path stay restricted too.
func allowedAuthsForRequest(ctx context.Context, meta map[string]any) *authRefSet {
	if set := allowedAuthsFromMetadata(meta); set != nil {
		return set
	}
	if ctx == nil {
		return nil
	}
	carrier := ctx.Value("gin")
	if concrete, isGin := carrier.(*gin.Context); isGin && concrete == nil {
		// A typed nil is non-nil as an interface and would panic inside Get.
		return nil
	}
	ginCtx, ok := carrier.(interface{ Get(string) (any, bool) })
	if !ok || ginCtx == nil {
		return nil
	}
	var refs []string
	if value, exists := ginCtx.Get(sdkaccess.AllowedAuthsContextKey); exists && value != nil {
		var isRefs bool
		if refs, isRefs = value.([]string); !isRefs {
			// An unreadable restriction must not widen access.
			return &authRefSet{}
		}
	}
	var emails *sdkaccess.EmailBinding
	if value, exists := ginCtx.Get(sdkaccess.AllowedEmailsContextKey); exists && value != nil {
		binding, isBinding := value.(*sdkaccess.EmailBinding)
		if !isBinding {
			return &authRefSet{}
		}
		emails = binding
	}
	return newAuthRefSet(refs, emails)
}

// AuthAllowedByRefs reports whether the credential is permitted by a client-key restriction
// given as credential IDs or file names. An empty restriction permits every credential.
func AuthAllowedByRefs(auth *Auth, refs []string) bool {
	return AuthAllowedByBinding(auth, refs, nil)
}

// AuthAllowedByBinding reports whether the credential is permitted by a client-key
// restriction made of credential IDs or file names and an account email binding. A
// credential matching either is allowed. No restriction permits every credential.
func AuthAllowedByBinding(auth *Auth, refs []string, emails *sdkaccess.EmailBinding) bool {
	set := newAuthRefSet(refs, emails)
	if set == nil {
		return true
	}
	return set.matches(auth)
}

// authRefSet is a parsed client-key credential restriction: exact credential IDs or file
// names plus a compiled account email binding. The zero value matches nothing.
type authRefSet struct {
	exact  map[string]struct{}
	emails *sdkaccess.EmailBinding
}

// newAuthRefSet builds the set. It returns nil when there are no refs and no email
// binding, which means unrestricted. A non-empty refs list of only blank items still
// yields a set that matches nothing.
func newAuthRefSet(refs []string, emails *sdkaccess.EmailBinding) *authRefSet {
	if len(refs) == 0 && emails == nil {
		return nil
	}
	set := &authRefSet{exact: make(map[string]struct{}, len(refs)), emails: emails}
	for _, ref := range refs {
		if trimmed := strings.TrimSpace(ref); trimmed != "" {
			set.exact[trimmed] = struct{}{}
		}
	}
	return set
}

// matches reports whether the credential ID or file name is in the set, or its account
// email matches the email binding.
func (s *authRefSet) matches(auth *Auth) bool {
	if s == nil || auth == nil {
		return false
	}
	if _, ok := s.exact[auth.ID]; ok {
		return true
	}
	if name := strings.TrimSpace(auth.FileName); name != "" {
		if _, ok := s.exact[name]; ok {
			return true
		}
	}
	return s.emails != nil && s.emails.Matches(auth.Provider, authEmail(auth))
}

// authEmail returns the account email recorded in the credential metadata, falling back
// to its attributes.
func authEmail(auth *Auth) string {
	if email := authMetadataString(auth, "email"); email != "" {
		return email
	}
	if auth != nil && auth.Attributes != nil {
		return strings.TrimSpace(auth.Attributes["email"])
	}
	return ""
}
