package scanner

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestV024ParameterizedWorkflowInScopeAndSecureNegative(t *testing.T) {
	const workflow = `id: reflection-test
kind: observation
name: Reflection check
steps:
  - use: http.get
    path: ./reflect.php
    save_as: baseline
  - use: http.parameter_replace
    input: baseline
    parameter: q
    value: VULNORA_REFLECTION_PROBE_2026_ABC
    save_as: mutated
  - use: http.get
    input: mutated
    save_as: probe
  - use: response.reflection_new
    input: probe
    baseline: baseline
    value: VULNORA_REFLECTION_PROBE_2026_ABC
    save_as: observed
result:
  confirmed_when: observed
  status: observed
`
	for _, reflects := range []bool{true, false} {
		t.Run(fmt.Sprintf("reflects=%v", reflects), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/reflect.php" {
					http.NotFound(w, r)
					return
				}
				w.Header().Set("Content-Type", "text/html")
				if reflects {
					fmt.Fprintf(w, "<p>%s</p>", r.URL.Query().Get("q"))
				} else {
					fmt.Fprint(w, "<p>fixed content</p>")
				}
			}))
			defer server.Close()
			dir := t.TempDir()
			if e := os.WriteFile(filepath.Join(dir, "reflection.yaml"), []byte(workflow), 0600); e != nil {
				t.Fatal(e)
			}
			report, e := Run(context.Background(), Config{Target: server.URL + "/", Scope: "path", WorkflowsDir: dir, RulesDir: t.TempDir(), MaxPages: 4})
			if e != nil {
				t.Fatal(e)
			}
			if report.Status != "completed" || report.Stats.Errors != 0 {
				t.Fatalf("invalid scan: %+v", report)
			}
			got := len(report.Observations)
			if reflects && got != 1 || !reflects && got != 0 {
				t.Fatalf("unexpected observations %d: %+v", got, report.Observations)
			}
		})
	}
}
