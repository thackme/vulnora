package scanner

import (
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// withOwnedLabFileCanary enables the existing YAML/JSON file workflows to
// discover and assess the bundled, harmless canary without a per-scan flag.
// It is deliberately NOT a general canary discovery mechanism: other targets
// require the operator's explicit -fi-canary and -fi-marker values.
func withOwnedLabFileCanary(cfg Config, labDir string) Config {
	if !cfg.Active || !cfg.AuthorizeLab || cfg.Scope != "path" ||
		cfg.FICanary != "" || cfg.FIMarker != "" {
		return cfg
	}
	target, err := url.Parse(cfg.Target)
	if err != nil || target == nil || target.Scheme != "http" ||
		target.Host != "127.0.0.1:18138" ||
		(target.EscapedPath() != "" && target.EscapedPath() != "/") ||
		target.RawQuery != "" || target.Fragment != "" || target.User != nil {
		return cfg
	}
	const marker = "VULNORA_R1_PAIRED_CANARY_2026_65"
	// Both local files must match the known non-secret lab fixture; a missing
	// or modified fixture disables auto-setup rather than weakening validation.
	for _, relative := range []string{
		"r1-fi-canary.txt", filepath.Join("r7-allowed", "r1-fi-canary.txt"),
	} {
		b, err := os.ReadFile(filepath.Join(labDir, relative))
		if err != nil || strings.TrimSpace(string(b)) != marker {
			return cfg
		}
	}
	cfg.FICanary = "r1-fi-canary.txt"
	cfg.FIMarker = marker
	return cfg
}
