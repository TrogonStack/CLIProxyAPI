package auth

import (
	"sync"
)

// trackAutoRefreshLocked counts a background refresh that StopAutoRefreshContext
// waits for, until the returned function is called. It expects m.mu to be held.
func (m *Manager) trackAutoRefreshLocked() func() {
	m.autoRefreshInFlight++
	if m.autoRefreshIdleCh == nil {
		m.autoRefreshIdleCh = make(chan struct{})
	}
	var once sync.Once
	return func() { once.Do(m.finishAutoRefreshInFlight) }
}
