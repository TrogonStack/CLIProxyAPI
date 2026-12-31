package auth

import (
	"context"
)

type credentialReplacementContextKey struct{}

// WithCredentialReplacement marks a save of credentials an operator supplied,
// such as an uploaded file. A shared store then keeps them even when they were
// stored before or the credential was deleted, which a routine save never does.
func WithCredentialReplacement(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, credentialReplacementContextKey{}, true)
}

// IsCredentialReplacement reports whether the save carries credentials that are
// meant to replace the stored ones: supplied by an operator or by a new sign-in.
func IsCredentialReplacement(ctx context.Context) bool {
	if HasAuthCreationIntent(ctx) {
		return true
	}
	if ctx == nil {
		return false
	}
	replaces, _ := ctx.Value(credentialReplacementContextKey{}).(bool)
	return replaces
}
