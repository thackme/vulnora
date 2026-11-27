package profile

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/YOUR_USERNAME/php-assessment/internal/scanner"
)

func TestV045PortableParameterAliasesAndEvidence(t *testing.T) {
	for _, secure := range []bool{false, true} {
		dir := t.TempDir()
		relative := ""
		m := Manifest{ID: "portable-verified-lab", Name: "Portable controlled tests", AllowedHosts: []string{"127.0.0.1"}, Checks: []Check{
			{Directory: relative, WorkflowID: "mapped-approved-fi-canary", Mode: "active", Discovery: &Discovery{PathSuffix: "/adapt/fi/", Parameter: "document", Category: "file_path_input", Confidence: "high", Reason: "Approved test-only alias"}},
			{Directory: relative, WorkflowID: "mapped-approved-sql-boolean", Mode: "active", Discovery: &Discovery{PathSuffix: "/adapt/sql.php", Parameter: "record", Category: "identifier_input", Confidence: "high", Reason: "Approved read-only numeric proof"}, PortableSQL: &PortableSQL{Reference: "7", Absent: "99999", RowMarker: "VULNORA_ROW_CUSTOM", NoRowMarker: "VULNORA_EMPTY_CUSTOM"}},
		}}
		// Tests execute from internal/profile. Resolve the workflow directory relative
		// to that package, then relative to the temporary manifest location.
		absolute, err := filepath.Abs("../../examples/approved-mapped-verification")
		if err != nil {
			t.Fatal(err)
		}
		// Copy fixtures into the manifest directory so Windows drive letters
		// never need to be made relative to one another.
		relative = "workflows"
		if err := os.Mkdir(filepath.Join(dir, relative), 0700); err != nil { t.Fatal(err) }
		for _, name := range []string{"fi.yaml", "reflection.yaml", "sql.json"} {
			data, err := os.ReadFile(filepath.Join(absolute, name)); if err != nil { t.Fatal(err) }
			if err := os.WriteFile(filepath.Join(dir, relative, name), data, 0600); err != nil { t.Fatal(err) }
		}
		for i := range m.Checks {
			m.Checks[i].Directory = relative
		}
		data, _ := json.Marshal(m)
		path := filepath.Join(dir, "profile.json")
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		loaded, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			switch r.URL.Path {
			case "/adapt/":
				fmt.Fprint(w, `<form action="fi/" method="get"><input name="document"></form><form action="sql.php" method="get"><input name="record"></form>`)
			case "/adapt/fi/":
				if !secure && r.URL.Query().Get("document") == "canary.txt" {
					fmt.Fprint(w, "VULNORA_CANARY_SAFE_2026_ABC")
				} else {
					fmt.Fprint(w, "default body")
				}
			case "/adapt/sql.php":
				v := r.URL.Query().Get("record")
				if v == "7" || (!secure && v == "7 AND 1=1") {
					fmt.Fprint(w, "VULNORA_ROW_CUSTOM")
				} else {
					fmt.Fprint(w, "VULNORA_EMPTY_CUSTOM")
				}
			default:
				http.NotFound(w, r)
			}
		}))
		defer server.Close()
		report, err := scanner.Run(context.Background(), scanner.Config{Target: server.URL + "/adapt/", Scope: "path", MaxPages: 5, RulesDir: t.TempDir(), Active: true, DisableAutoProbes: true, FICanary: "canary.txt", FIMarker: "VULNORA_CANARY_SAFE_2026_ABC", WorkflowDefinitions: loaded.Definitions, DiscoveryFilters: loaded.DiscoveryFilters})
		if err != nil {
			t.Fatal(err)
		}
		coverage := loaded.Coverage(report)
		summary := scanner.SummarizeCoverage(coverage)
		if report.Stats.WorkflowsExecuted != 2 || summary.Total != 2 || report.Stats.Errors != 0 {
			t.Fatalf("stats=%+v coverage=%+v errors=%v", report.Stats, coverage, report.Errors)
		}
		if secure && (summary.Confirmed != 0 || summary.NoMatch != 2) {
			t.Fatalf("secure %+v", summary)
		}
		if !secure && summary.Confirmed != 2 {
			t.Fatalf("vulnerable %+v", summary)
		}
		per := loaded.ParameterCoverage(report)
		if len(per) != 2 {
			t.Fatalf("expected two per-parameter entries, got %+v", per)
		}
		names := map[string]bool{}
		for _, e := range per {
			names[e.Parameter] = true
			if e.Outcome == "inconclusive" {
				t.Fatalf("unexpected inconclusive: %+v", e)
			}
		}
		if !names["document"] || !names["record"] {
			t.Fatalf("aliases not used: %+v", per)
		}
	}
}
func TestV045RejectUnsafePortableSQLValues(t *testing.T) {
	base, err := os.ReadFile("../../profiles/php-lab-portable-binding-example.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"7;DELETE", "-7", "123456789", "1 OR 1=1"} {
		s := strings.Replace(string(base), `"reference": "1"`, `"reference": "`+value+`"`, 1)
		// Keep relative paths resolving from profiles/ for this validation test.
		file := "../../profiles/.v045-unsafe-check.json"
		if err := os.WriteFile(file, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
		_, err := Load(file)
		os.Remove(file)
		if err == nil {
			t.Errorf("accepted unsafe reference %q", value)
		}
	}
}
