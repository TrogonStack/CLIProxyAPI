package config

import (
	"fmt"
	"strings"
	"time"
)

// MinQuotaUsageCheckInterval is the smallest allowed interval for the background quota usage check.
const MinQuotaUsageCheckInterval = 5 * time.Minute

// ParseQuotaUsageCheckInterval parses a quota-usage-check-interval value.
// An empty or zero value disables the check and returns 0. A positive value
// below MinQuotaUsageCheckInterval is raised to it and reported as clamped.
func ParseQuotaUsageCheckInterval(raw string) (interval time.Duration, clamped bool, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, false, nil
	}
	parsed, errParse := time.ParseDuration(raw)
	if errParse != nil {
		return 0, false, fmt.Errorf("invalid quota-usage-check-interval: %w", errParse)
	}
	if parsed <= 0 {
		return 0, false, nil
	}
	if parsed < MinQuotaUsageCheckInterval {
		return MinQuotaUsageCheckInterval, true, nil
	}
	return parsed, false, nil
}
