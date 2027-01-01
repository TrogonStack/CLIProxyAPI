package auth

import "context"

type refreshedFromContextKey struct{}

// withRefreshedFrom marks a save made by a refresh.
func withRefreshedFrom(ctx context.Context, mode updateAuthMode, base *Auth) context.Context {
	if mode != updateModeRefresh || base == nil {
		return ctx
	}
	return WithRefreshedFrom(ctx, base)
}

// WithRefreshedFrom marks a save as the result of refreshing base.
func WithRefreshedFrom(ctx context.Context, base *Auth) context.Context {
	return context.WithValue(ctx, refreshedFromContextKey{}, base.Clone())
}

// RefreshedFrom returns the credential a save was refreshed from, or nil for any other
// save. A shared store uses it to notice that other credentials were stored since.
func RefreshedFrom(ctx context.Context) *Auth {
	if ctx == nil {
		return nil
	}
	base, _ := ctx.Value(refreshedFromContextKey{}).(*Auth)
	return base
}
