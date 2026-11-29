package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestParseQuotaUsageCheckInterval(t *testing.T) {
	tests := []struct {
		raw         string
		want        time.Duration
		wantClamped bool
		wantErr     bool
	}{
		{raw: "", want: 0},
		{raw: "  ", want: 0},
		{raw: "0", want: 0},
		{raw: "0s", want: 0},
		{raw: "-5m", want: 0},
		{raw: "30m", want: 30 * time.Minute},
		{raw: " 1h ", want: time.Hour},
		{raw: "5m", want: 5 * time.Minute},
		{raw: "1m", want: 5 * time.Minute, wantClamped: true},
		{raw: "1s", want: 5 * time.Minute, wantClamped: true},
		{raw: "abc", wantErr: true},
		{raw: "10", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.raw, func(t *testing.T) {
			got, clamped, err := ParseQuotaUsageCheckInterval(tc.raw)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if got != tc.want || clamped != tc.wantClamped {
				t.Fatalf("got (%v, %v), want (%v, %v)", got, clamped, tc.want, tc.wantClamped)
			}
		})
	}
}

func loadQuotaUsageConfig(t *testing.T, yaml string) *Config {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	return cfg
}

func TestQuotaUsageCheckIntervalFromV8Config(t *testing.T) {
	t.Run("default disabled", func(t *testing.T) {
		cfg := loadQuotaUsageConfig(t, "config-version: 8\n")
		if cfg.QuotaUsageCheckInterval != "" {
			t.Fatalf("default = %q, want empty", cfg.QuotaUsageCheckInterval)
		}
		if d, _, err := ParseQuotaUsageCheckInterval(cfg.QuotaUsageCheckInterval); d != 0 || err != nil {
			t.Fatalf("default parse = (%v, %v)", d, err)
		}
	})
	t.Run("configured under routing.cooldown", func(t *testing.T) {
		cfg := loadQuotaUsageConfig(t, "config-version: 8\nrouting:\n  cooldown:\n    quota-usage-check-interval: \"30m\"\n")
		if cfg.QuotaUsageCheckInterval != "30m" {
			t.Fatalf("value = %q, want 30m", cfg.QuotaUsageCheckInterval)
		}
		if d, clamped, err := ParseQuotaUsageCheckInterval(cfg.QuotaUsageCheckInterval); d != 30*time.Minute || clamped || err != nil {
			t.Fatalf("parse = (%v, %v, %v)", d, clamped, err)
		}
	})
	t.Run("below minimum is clamped", func(t *testing.T) {
		cfg := loadQuotaUsageConfig(t, "config-version: 8\nrouting:\n  cooldown:\n    quota-usage-check-interval: \"10s\"\n")
		d, clamped, err := ParseQuotaUsageCheckInterval(cfg.QuotaUsageCheckInterval)
		if d != MinQuotaUsageCheckInterval || !clamped || err != nil {
			t.Fatalf("parse = (%v, %v, %v)", d, clamped, err)
		}
	})
}
