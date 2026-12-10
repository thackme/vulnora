package advisory

import "testing"

func TestCorrelateComposerReviews(t *testing.T) {
	tests := []struct {
		name, declared, installed, want string
		both bool
	}{
		{"matching", "v5.6.3", "5.6.3", "matching_versions", true},
		{"conflict", "5.6.2", "5.6.3", "version_conflict", true},
		{"unknown", "dev-main", "5.6.3", "unknown_version", true},
		{"missing", "5.6.2", "", "missing_counterpart", true},
		{"single", "5.6.2", "", "single_inventory", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rows := []ComponentReview{{Component:"phpunit/phpunit", Version:tc.declared, InventoryKind:"composer_lock", Exploitability:"not_established"}}
			if tc.installed != "" {
				rows = append(rows, ComponentReview{Component:"phpunit/phpunit", Version:tc.installed, InventoryKind:"composer_installed", Exploitability:"not_established"})
			}
			CorrelateComposerReviews(rows, true, tc.both)
			for _, r := range rows {
				if r.Correlation != tc.want || r.Exploitability != "not_established" {
					t.Fatalf("unexpected correlation: %+v", r)
				}
			}
		})
	}
}
