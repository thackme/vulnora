package profile

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/YOUR_USERNAME/php-assessment/internal/scanner"
)

func TestV044UnifiedThreeCategoryCoverage(t *testing.T) {
	for _, secure := range []bool{false, true} {
		group := "verification"
		filename := "../../profiles/php-lab-unified-verification.json"
		if secure {
			group = "verification-secure"
			filename = "../../profiles/php-lab-unified-verification-secure.json"
		}
		p, err := Load(filename)
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/" + group + "/":
				fmt.Fprint(w, `<a href="fi/?page=default.php">FI</a><a href="sql.php?item=1">SQL</a><a href="reflection.php?search=hello">Search</a>`)
			case "/" + group + "/fi/":
				if r.URL.Query().Get("page") == "canary.txt" && !secure {
					fmt.Fprint(w, "VULNORA_CANARY_SAFE_2026_ABC")
				} else {
					fmt.Fprint(w, "default body")
				}
			case "/" + group + "/sql.php":
				val := r.URL.Query().Get("item")
				if val == "1" || (val == "1 AND 1=1" && !secure) {
					fmt.Fprint(w, "VULNORA_SQL_ROW_LAB")
				} else {
					fmt.Fprint(w, "VULNORA_SQL_NO_ROW")
				}
			case "/" + group + "/reflection.php":
				fmt.Fprint(w, "<html><body><p>", r.URL.Query().Get("search"), "</p></body></html>")
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()
		r, err := scanner.Run(context.Background(), scanner.Config{Target: srv.URL + "/" + group + "/", Scope: "path", MaxPages: 7, RulesDir: t.TempDir(), Active: true, DisableAutoProbes: true, FICanary: "canary.txt", FIMarker: "VULNORA_CANARY_SAFE_2026_ABC", WorkflowDefinitions: p.Definitions, DiscoveryFilters: p.DiscoveryFilters})
		if err != nil {
			t.Fatal(err)
		}
		if r.Stats.WorkflowsExecuted != 3 || r.Stats.Errors != 0 || r.Stats.WorkflowsSkipped != 0 {
			t.Fatalf("stats: %+v errors: %v", r.Stats, r.Errors)
		}
		coverage := p.Coverage(r)
		summary := scanner.SummarizeCoverage(coverage)
		if summary.Total != 3 || summary.Observed != 1 {
			t.Fatalf("incorrect summary: %+v, coverage %+v", summary, coverage)
		}
		if secure && (summary.Confirmed != 0 || summary.NoMatch != 2) {
			t.Fatalf("secure results: %+v", summary)
		}
		if !secure && (summary.Confirmed != 2 || summary.NoMatch != 0) {
			t.Fatalf("vulnerable results: %+v", summary)
		}
		for _, finding := range r.Findings {
			if finding.VulnerabilityID == "php.sql_boolean_injection" && strings.Contains(finding.Evidence, "XSS") {
				t.Fatalf("SQL evidence mislabeled: %s", finding.Evidence)
			}
		}
	}
}
func TestV044CoverageStates(t *testing.T) {
	entries := []scanner.CoverageEntry{{Outcome: "confirmed"}, {Outcome: "observed"}, {Outcome: "no_match"}, {Outcome: "not_applicable"}, {Outcome: "inconclusive"}, {Outcome: "not_assessed"}, {Outcome: "potential"}, {Outcome: "verified"}, {Outcome: "unexpected"}}
	got := scanner.SummarizeCoverage(entries)
	if got.Total != 9 || got.Confirmed != 1 || got.Observed != 1 || got.NoMatch != 1 || got.NotApplicable != 1 || got.Inconclusive != 1 || got.NotAssessed != 1 || got.Potential != 1 || got.VerifiedChains != 1 || got.Other != 1 {
		t.Fatalf("coverage summary inaccurate: %+v", got)
	}
}
