package config

import (
	"os"
	"path/filepath"
	"testing"
)

// The fork documents its settings outside upstream's template, so the file must stay valid.
func TestForkExampleConfigParses(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "config.trogonstack.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := ParseConfigBytes(data)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.CodexTurnCosts.Enabled || cfg.QuotaUsageCheckInterval != "0" || len(cfg.APIKeys) != 1 {
		t.Fatalf("settings were not read: turn costs %v, quota check %q, keys %d", cfg.CodexTurnCosts.Enabled, cfg.QuotaUsageCheckInterval, len(cfg.APIKeys))
	}
	if len(cfg.OAuthOnlyFields) != 0 {
		t.Fatalf("unexpected fields: %v", cfg.OAuthOnlyFields)
	}
}
