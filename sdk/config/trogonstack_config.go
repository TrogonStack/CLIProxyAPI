package config

import (
	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

type APIKeyEntry = internalconfig.APIKeyEntry

// EmailMatcher binds a client API key to credentials by account email.
type EmailMatcher = internalconfig.EmailMatcher
