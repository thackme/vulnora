package scanner

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestV032LooseComparisonProofPositiveNegativePassive(t *testing.T) {
	for _, vulnerable := range []bool{true, false} {
		t.Run(fmt.Sprint(vulnerable), func(t *testing.T) {
			count := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !strings.HasPrefix(r.URL.Path, "/type-juggle-") {
					fmt.Fprint(w, "<html>lab</html>")
					return
				}
				count++
				token := r.URL.Query().Get("token")
				if token == "0e123456789012" || (vulnerable && token == "0e987654321098") {
					fmt.Fprint(w, "VULNORA_ACCESS_GRANTED_LAB_ONLY")
					return
				}
				w.WriteHeader(403)
				fmt.Fprint(w, "VULNORA_ACCESS_DENIED")
			}))
			defer server.Close()
			folder := "php-loose-comparison-secure"
			if vulnerable {
				folder = "php-loose-comparison"
			}
			src := filepath.Join("..", "..", "examples", folder, "comparison.yaml")
			data, err := os.ReadFile(src)
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "comparison.yaml"), data, 0600); err != nil {
				t.Fatal(err)
			}
			cfg := Config{Target: server.URL + "/", Scope: "path", WorkflowsDir: dir, RulesDir: t.TempDir(), Active: true, DisableAutoProbes: true, MaxPages: 2}
			report, err := Run(context.Background(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			if report.Stats.Errors != 0 || report.Stats.ActiveRequests != 3 || report.Stats.WorkflowsExecuted != 1 || count != 4 {
				t.Fatalf("unexpected stats=%+v count=%d errors=%+v", report.Stats, count, report.Errors)
			}
			confirmed := 0
			for _, finding := range report.Findings {
				if finding.Status == "confirmed" && finding.VulnerabilityID == "php.loose_comparison_bypass" {
					confirmed++
				}
			}
			if confirmed != 0 && !vulnerable || confirmed != 1 && vulnerable {
				t.Fatalf("unexpected proof count %d vulnerable %t", confirmed, vulnerable)
			}
			count = 0
			cfg.Active = false
			passive, err := Run(context.Background(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			if count != 0 || passive.Stats.ActiveRequests != 0 || passive.Stats.WorkflowsSkipped != 1 {
				t.Fatalf("passive performed probes: count=%d stats=%+v", count, passive.Stats)
			}
		})
	}
}
