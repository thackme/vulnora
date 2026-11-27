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

func TestV033DeserializationPositiveNegativeAndPassive(t *testing.T) {
	for _, vulnerable := range []bool{true, false} {
		t.Run(fmt.Sprint(vulnerable), func(t *testing.T) {
			count := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !strings.HasPrefix(r.URL.Path, "/deser-") {
					fmt.Fprint(w, "<html>lab</html>")
					return
				}
				count++
				v := r.URL.Query().Get("data")
				switch v {
				case `s:4:"safe";`:
					fmt.Fprint(w, "VULNORA_SAFE_SCALAR")
				case `O:16:"VulnoraLabCanary":0:{}`:
					if vulnerable {
						fmt.Fprint(w, "VULNORA_WAKEUP_LAB_ONLY")
					}
				case "VULNORA_MALFORMED_CONTROL":
					w.WriteHeader(422)
					fmt.Fprint(w, "INVALID_INPUT")
				}
			}))
			defer server.Close()
			folder := "php-deserialization-secure"
			if vulnerable {
				folder = "php-deserialization"
			}
			cfg := Config{Target: server.URL + "/", Scope: "path", WorkflowsDir: filepath.Join("..", "..", "examples", folder), RulesDir: t.TempDir(), Active: true, DisableAutoProbes: true, MaxPages: 2, RequireWorkflows: true}
			report, err := Run(context.Background(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			if report.Stats.ActiveRequests != 3 || report.Stats.WorkflowRequests != 4 || report.Stats.WorkflowsExecuted != 1 || report.Stats.Errors != 0 || count != 4 {
				t.Fatalf("unexpected stats %+v count %d errors %+v", report.Stats, count, report.Errors)
			}
			confirmed := 0
			for _, f := range report.Findings {
				if f.VulnerabilityID == "php.unsafe_object_deserialization" && f.Status == "confirmed" {
					confirmed++
				}
			}
			if vulnerable && confirmed != 1 || !vulnerable && confirmed != 0 {
				t.Fatalf("unexpected confirmations %d", confirmed)
			}
			wantOutcome := "assessed_no_finding"
			if vulnerable {
				wantOutcome = "confirmed"
			}
			if len(report.ParameterAssessments) != 1 || report.ParameterAssessments[0].Outcome != wantOutcome || report.ParameterAssessments[0].Parameter != "data" {
				t.Fatalf("missing explicit R4 evidence: %+v", report.ParameterAssessments)
			}
			if len(report.WorkflowOutcomes) != 1 || report.WorkflowOutcomes[0].Outcome != map[bool]string{true: "result_observed", false: "assessed_no_finding"}[vulnerable] {
				t.Fatalf("unexpected R4 workflow ledger: %+v", report.WorkflowOutcomes)
			}
			cfg.Active = false
			count = 0
			passive, err := Run(context.Background(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			if count != 0 || passive.Stats.WorkflowsSkipped != 1 || passive.Stats.ActiveRequests != 0 {
				t.Fatalf("passive execution: %+v count %d", passive.Stats, count)
			}
		})
	}
}
func TestV033MissingExplicitWorkflowFails(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "ok") }))
	defer srv.Close()
	for _, dir := range []string{filepath.Join(t.TempDir(), "missing"), t.TempDir()} {
		_, err := Run(context.Background(), Config{Target: srv.URL, RulesDir: t.TempDir(), WorkflowsDir: dir, RequireWorkflows: true})
		if err == nil || !strings.Contains(err.Error(), "no workflow definitions") {
			t.Fatalf("expected workflow error, got %v", err)
		}
	}
	// Implicit empty workflow directories remain valid for library callers.
	d := t.TempDir()
	_ = os.WriteFile(filepath.Join(d, "notes.txt"), []byte("note"), 0600)
	_, err := Run(context.Background(), Config{Target: srv.URL, RulesDir: t.TempDir(), WorkflowsDir: d})
	if err != nil {
		t.Fatal(err)
	}
}
