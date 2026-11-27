package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestP389FollowupAutomaticVersionObservationOnly(t *testing.T) {
	for _, tc := range []struct {
		version string
		expect  int
	}{
		{"8.5.12", 1}, {"8.5.13", 0}, {"8.2.35", 0},
	} {
		t.Run(tc.version, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("X-Powered-By", "PHP/"+tc.version)
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte("<html>fixture</html>"))
			}))
			defer srv.Close()
			cfg := Config{Target: srv.URL + "/", Scope: "path", MaxPages: 1, MaxRequests: 3,
				RulesDir: t.TempDir(), WorkflowsDir: filepath.Join("..", "..", "workflows"),
				WorkflowIDs:       []string{"php-session-shutdown-uaf-advisory"},
				AdvisoriesFile:    filepath.Join("..", "..", "intelligence", "php-advisories.json"),
				DisableAutoProbes: true}
			rpt, err := Run(context.Background(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			if len(rpt.Observations) != tc.expect {
				t.Fatalf("observations=%d want %d: %+v", len(rpt.Observations), tc.expect, rpt.Observations)
			}
			if len(rpt.Findings) != 0 {
				t.Fatalf("version-only workflow made findings: %+v", rpt.Findings)
			}
			for _, obs := range rpt.Observations {
				if obs.Kind != "observation" || obs.Status != "observed" {
					t.Fatalf("unsafe state: %+v", obs)
				}
			}
			if rpt.Stats.RequestsTotal != 1 {
				t.Fatalf("extra HTTP probes: %d", rpt.Stats.RequestsTotal)
			}
		})
	}
}
