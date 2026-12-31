package executor

import (
	neturl "net/url"
)

func codexNeedsOriginalOAuth(u *neturl.URL) bool {
	if u == nil || u.Scheme != "https" || u.Host != "chatgpt.com" {
		return false
	}
	return u.Path == "/backend-api/codex/alpha/search" || u.Path == "/backend-api/wham/usage/thread-estimates/query"
}
