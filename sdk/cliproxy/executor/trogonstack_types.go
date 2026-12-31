package executor

// AllowedAuthsMetadataKey restricts auth selection to the listed credentials. Each item
// matches a credential ID or file name. Missing or empty means no restriction.
const AllowedAuthsMetadataKey = "allowed_auths"

// AllowedEmailsMetadataKey carries the compiled account email restriction of the client key
// (*access.EmailBinding) next to AllowedAuthsMetadataKey. A value of another type fails closed.
const AllowedEmailsMetadataKey = "allowed_emails"
