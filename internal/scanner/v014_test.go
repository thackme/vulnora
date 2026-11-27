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

const sessionMarkerWorkflow = `id: auth-marker
name: Auth marker
kind: observation
severity: info
steps:
  - use: http.request
    method: GET
    path: ./proof
    auth_context: anonymous
    save_as: anon
  - use: http.request
    method: GET
    path: ./proof
    auth_context: configured
    save_as: configured
  - use: response.auth_marker_observed
    input: configured
    baseline: anon
    value: authenticated:vulnora-test
    save_as: seen
result:
  confirmed_when: seen
  status: observed
`
const sessionContinuityWorkflow = `id: continuity
name: Session continuity
kind: observation
severity: info
steps:
  - use: http.request
    method: GET
    path: ./proof
    auth_context: configured
    save_as: first
  - use: http.request
    method: GET
    path: ./proof
    auth_context: configured
    save_as: second
  - use: response.session_continuity_observed
    input: second
    baseline: first
    value: authenticated:vulnora-test
    save_as: persistent
result:
  confirmed_when: persistent
  status: observed
`

func TestV014SessionMarkerWithNegativeContexts(t *testing.T) {
	for _, tc := range []struct {
		name string
		mode string
		want int
	}{
		{"configured marker", "configured", 2},
		{"marker absent", "none", 0},
		{"public marker", "public", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/lab/proof" {
					fmt.Fprint(w, "home")
					return
				}
				isConfigured := r.Header.Get("Cookie") == "vulnora_lab_session=demo"
				if tc.mode == "public" || (tc.mode == "configured" && isConfigured) {
					fmt.Fprint(w, "authenticated:vulnora-test")
					return
				}
				w.WriteHeader(401)
				fmt.Fprint(w, "anonymous")
			}))
			defer srv.Close()
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "marker.yaml"), []byte(sessionMarkerWorkflow), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "continuity.yaml"), []byte(sessionContinuityWorkflow), 0600); err != nil {
				t.Fatal(err)
			}
			report, err := Run(context.Background(), Config{Target: srv.URL + "/lab/", Scope: "path", Cookie: "vulnora_lab_session=demo", RulesDir: t.TempDir(), WorkflowsDir: dir})
			if err != nil {
				t.Fatal(err)
			}
			if len(report.Observations) != tc.want || len(report.Findings) != 0 || len(report.VerifiedCapabilities) != 0 || report.Stats.Errors != 0 {
				t.Fatalf("observations=%d want=%d findings=%d capabilities=%d errors=%d", len(report.Observations), tc.want, len(report.Findings), len(report.VerifiedCapabilities), report.Stats.Errors)
			}
			for _, obs := range report.Observations {
				if obs.Status != "observed" {
					t.Fatalf("bad status %q", obs.Status)
				}
				if strings.Contains(fmt.Sprint(obs), "vulnora_lab_session=demo") {
					t.Fatal("cookie leaked into observation")
				}
			}
		})
	}
}
