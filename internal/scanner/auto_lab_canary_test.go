package scanner

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAutoFirstOwnedLoopbackCanaryScope(t *testing.T) {
	lab := t.TempDir()
	const marker = "VULNORA_R1_PAIRED_CANARY_2026_65\n"
	if err := os.MkdirAll(filepath.Join(lab, "r7-allowed"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"r1-fi-canary.txt", filepath.Join("r7-allowed", "r1-fi-canary.txt")} {
		if err := os.WriteFile(filepath.Join(lab, name), []byte(marker), 0600); err != nil {
			t.Fatal(err)
		}
	}
	approved := Config{Target: "http://127.0.0.1:18138/", Scope: "path", Active: true, AuthorizeLab: true}
	enabled := withOwnedLabFileCanary(approved, lab)
	if enabled.FICanary != "r1-fi-canary.txt" || enabled.FIMarker != "VULNORA_R1_PAIRED_CANARY_2026_65" {
		t.Fatalf("approved local fixture not enabled: %#v", enabled)
	}
	cases := []struct {
		name   string
		mutate func(*Config)
	}{
		{"other_port", func(c *Config) { c.Target = "http://127.0.0.1:18141/" }},
		{"other_host", func(c *Config) { c.Target = "http://192.168.1.10:18138/" }},
		{"localhost_alias", func(c *Config) { c.Target = "http://localhost:18138/" }},
		{"https", func(c *Config) { c.Target = "https://127.0.0.1:18138/" }},
		{"different_path", func(c *Config) { c.Target = "http://127.0.0.1:18138/sql-vulnerable.php" }},
		{"query", func(c *Config) { c.Target = "http://127.0.0.1:18138/?a=1" }},
		{"unauthorized", func(c *Config) { c.AuthorizeLab = false }},
		{"inactive", func(c *Config) { c.Active = false }},
		{"host_scope", func(c *Config) { c.Scope = "host" }},
		{"explicit_canary", func(c *Config) { c.FICanary = "operator.txt"; c.FIMarker = "OPERATOR_MARKER_2026" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := approved
			tc.mutate(&c)
			got := withOwnedLabFileCanary(c, lab)
			if got.FICanary != c.FICanary || got.FIMarker != c.FIMarker {
				t.Fatalf("auto canary escaped its scope: %#v", got)
			}
		})
	}
	if err := os.WriteFile(filepath.Join(lab, "r7-allowed", "r1-fi-canary.txt"), []byte("wrong"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := withOwnedLabFileCanary(approved, lab); got.FICanary != "" || got.FIMarker != "" {
		t.Fatal("modified local canary enabled automatic file probes")
	}
}
