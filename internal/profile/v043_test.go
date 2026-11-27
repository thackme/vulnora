package profile

import (
	"context"
	"fmt"
	"github.com/YOUR_USERNAME/php-assessment/internal/scanner"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestV043MappedApprovedVerificationAndSecureControls(t *testing.T) {
	for _, secure := range []bool{false, true} {
		t.Run(fmt.Sprintf("secure=%t", secure), func(t *testing.T) {
			group := "verification"
			manifest := "../../profiles/php-lab-approved-verification.json"
			if secure {
				group = "verification-secure"
				manifest = "../../profiles/php-lab-approved-verification-secure.json"
			}
			p, err := Load(manifest)
			if err != nil {
				t.Fatal(err)
			}
			if err := p.ValidateTarget("https://example.com/", true); err == nil {
				t.Fatal("external host allowed")
			}
			if err := p.ValidateTarget("http://127.0.0.1/", false); err == nil {
				t.Fatal("passive profile allowed")
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/html")
				switch r.URL.Path {
				case "/" + group + "/":
					fmt.Fprintf(w, `<a href="fi/?page=default.php">FI</a><a href="sql.php?item=1">SQL</a>`)
				case "/" + group + "/fi/":
					w.WriteHeader(200)
					if r.URL.Query().Get("page") == "canary.txt" && !secure {
						fmt.Fprint(w, "VULNORA_CANARY_SAFE_2026_ABC")
					} else {
						fmt.Fprint(w, "default body")
					}
				case "/" + group + "/sql.php":
					v := r.URL.Query().Get("item")
					if v == "1" || (v == "1 AND 1=1" && !secure) {
						fmt.Fprint(w, "VULNORA_SQL_ROW_LAB")
					} else {
						fmt.Fprint(w, "VULNORA_SQL_NO_ROW")
					}
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			cfg := scanner.Config{Target: server.URL + "/" + group + "/", Scope: "path", MaxPages: 6, RulesDir: t.TempDir(), Active: true, DisableAutoProbes: true, FICanary: "canary.txt", FIMarker: "VULNORA_CANARY_SAFE_2026_ABC", WorkflowDefinitions: p.Definitions, DiscoveryFilters: p.DiscoveryFilters}
			r, err := scanner.Run(context.Background(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			if r.Stats.Errors != 0 || r.Stats.WorkflowsExecuted != 2 || r.Stats.WorkflowsSkipped != 0 {
				t.Fatalf("incorrect execution: %+v errors %v", r.Stats, r.Errors)
			}
			if !secure && (len(r.Findings) != 2 || len(r.VerifiedCapabilities) != 1) {
				t.Fatalf("expected both distinct verified findings: %+v", r.Findings)
			}
			if secure && len(r.Findings) != 0 {
				t.Fatalf("secure scenario false positive: %+v", r.Findings)
			}
			cov := p.Coverage(r)
			for _, c := range cov {
				if c.ApplicabilityConfidence != "high" {
					t.Fatal(c)
				}
				if secure && c.Outcome != "no_match" || !secure && c.Outcome != "confirmed" {
					t.Fatalf("unexpected coverage: %+v", cov)
				}
			}
			for _, u := range r.RuleChecked {
				if strings.Contains(u, "VULNORA_SAFE_") {
					t.Fatalf("probe marker leaked: %s", u)
				}
			}
		})
	}
}

func TestV043InconclusiveCoverage(t *testing.T) {
	p, err := Load("../../profiles/php-lab-approved-verification.json")
	if err != nil {
		t.Fatal(err)
	}
	c := p.Coverage(scanner.Report{ParameterAssessments: []scanner.ParameterAssessment{{Workflow: "mapped-approved-sql-boolean", Outcome: "inconclusive"}}})
	for _, v := range c {
		if v.WorkflowID == "mapped-approved-sql-boolean" && v.Outcome != "inconclusive" {
			t.Fatal(v)
		}
	}
}

func TestV043MissingDiscoveredInputsAreNotProbed(t *testing.T) {
	p, err := Load("../../profiles/php-lab-approved-verification.json")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/verification/" {
			t.Errorf("unexpected probe %s", r.URL.Path)
		}
		fmt.Fprint(w, `<html><body>No approved input on this page</body></html>`)
	}))
	defer srv.Close()
	r, err := scanner.Run(context.Background(), scanner.Config{Target: srv.URL + "/verification/", Scope: "path", RulesDir: t.TempDir(), Active: true, DisableAutoProbes: true, FICanary: "canary.txt", FIMarker: "VULNORA_CANARY_SAFE_2026_ABC", WorkflowDefinitions: p.Definitions, DiscoveryFilters: p.DiscoveryFilters})
	if err != nil {
		t.Fatal(err)
	}
	if r.Stats.ActiveRequests != 0 || r.Stats.WorkflowsSkipped != 2 || r.Stats.Errors != 0 {
		t.Fatalf("unexpected discovery skip %+v", r.Stats)
	}
	for _, c := range p.Coverage(r) {
		if c.Outcome != "not_applicable" {
			t.Fatalf("false assessment: %+v", c)
		}
	}
}
