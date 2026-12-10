package advisory

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestReviewComposerInstalled(t *testing.T) {
	tests := []struct {
		name string
		body string
		status string
		invalid bool
	}{
		{"composer1", `[{"name":"phpunit/phpunit","version":"5.6.2"}]`, "upstream_affected_range", false},
		{"composer2", `{"packages":[{"name":"phpunit/phpunit","version":"5.6.3"}],"dev":true}`, "outside_documented_affected_range", false},
		{"unknown", `{"packages":[{"name":"phpunit/phpunit","version":"dev-main"}]}`, "unknown", false},
		{"absent", `{"packages":[{"name":"example/package","version":"1.0.0"}]}`, "", false},
		{"empty", `[]`, "", false},
		{"missing", `{}`, "", true},
		{"invalid", `{"packages":`, "", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "installed.json")
			if err := os.WriteFile(p, []byte(tc.body), 0600); err != nil {
				t.Fatal(err)
			}
			rows, err := ReviewComposerInstalled(p)
			if tc.invalid {
				if err == nil {
					t.Fatal("expected invalid metadata error")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if tc.status == "" {
				if len(rows) != 0 {
					t.Fatalf("expected no matches, got %+v", rows)
				}
				return
			}
			if len(rows) != 1 {
				t.Fatalf("expected one row, got %d", len(rows))
			}
			row := rows[0]
			if row.VersionStatus != tc.status || row.InventoryKind != "composer_installed" || row.InventorySection != "installed_metadata" || row.Exploitability != "not_established" || row.InventorySHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(tc.body))) {
				t.Fatalf("unexpected installed metadata review: %+v", row)
			}
		})
	}
}
