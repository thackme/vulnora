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

const contextWorkflow = `id: compare-auth
name: Comparison only
kind: observation
severity: info
steps:
  - use: http.request
    method: GET
    path: ./session
    auth_context: anonymous
    save_as: anon
  - use: http.request
    method: GET
    path: ./session
    auth_context: configured
    save_as: configured
  - use: response.auth_context_difference
    input: configured
    baseline: anon
    save_as: different
result:
  confirmed_when: different
  status: observed
`

func TestV013AuthContextsDoNotLeakCookie(t *testing.T) {
	anonCount, configuredCount := 0, 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/lab/session" {
			if r.Header.Get("Cookie") == "" {
				anonCount++
				fmt.Fprint(w, "anonymous")
			} else if r.Header.Get("Cookie") == "vulnora_lab_session=demo" {
				configuredCount++
				fmt.Fprint(w, "configured")
			} else {
				t.Errorf("unexpected cookie context: %q", r.Header.Get("Cookie"))
			}
			return
		}
		fmt.Fprint(w, "HOME")
	}))
	defer srv.Close()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "test.yaml"), []byte(contextWorkflow), 0600); err != nil {
		t.Fatal(err)
	}
	report, err := Run(context.Background(), Config{Target: srv.URL + "/lab/", Scope: "path", RulesDir: t.TempDir(), WorkflowsDir: dir, Cookie: "vulnora_lab_session=demo"})
	if err != nil {
		t.Fatal(err)
	}
	if anonCount != 1 || configuredCount != 1 || len(report.Observations) != 1 || report.Observations[0].Status != "observed" || len(report.Findings) != 0 {
		t.Fatalf("unexpected result: anon=%d configured=%d obs=%+v findings=%+v errors=%v", anonCount, configuredCount, report.Observations, report.Findings, report.Errors)
	}
	proof := report.Observations[0].EvidenceRecords
	if len(proof) != 1 || proof[0].InputStep != "configured" || proof[0].BaselineStep != "anon" || proof[0].BodySHA256 == "" || strings.Contains(fmt.Sprint(proof), "vulnora_lab_session") {
		t.Fatalf("unsafe or missing evidence: %+v", proof)
	}
}

func TestV013SameResponseYieldsNoObservation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "identical") }))
	defer srv.Close()
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "check.yaml"), []byte(contextWorkflow), 0600)
	report, err := Run(context.Background(), Config{Target: srv.URL + "/lab/", Scope: "path", RulesDir: t.TempDir(), WorkflowsDir: dir, Cookie: "vulnora_lab_session=demo"})
	if err != nil || len(report.Observations) != 0 || len(report.Findings) != 0 {
		t.Fatalf("false positive: %+v err %v", report, err)
	}
}
