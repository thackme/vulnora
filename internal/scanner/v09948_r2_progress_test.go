package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestR2ProgressScannerAuthorizationAndBudget(t *testing.T) {
	hits := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			hits++
			w.Header().Set("X-Vulnora-R2-Fixture", "1")
			w.Header().Set("X-Vulnora-R2-Multipart", "received")
			w.Header().Set("X-Vulnora-R2-Progress-Enabled", "1")
		}
		w.WriteHeader(200)
	}))
	defer server.Close()
	base := t.TempDir()
	rules := filepath.Join(base, "checks")
	if err := os.MkdirAll(rules, 0755); err != nil {
		t.Fatal(err)
	}
	cfg := Config{Target: server.URL + "/r2-session-progress.php", R2ProgressURL: server.URL + "/r2-session-progress.php", Scope: "path", MaxPages: 1, MaxRequests: 10, RulesDir: rules, WorkflowsDir: filepath.Join("..", "..", "workflows"), Timeout: 3 * time.Second, DisableAutoProbes: true}
	if _, err := Run(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "-active") {
		t.Fatalf("missing auth unexpectedly accepted: %v", err)
	}
	if hits != 0 {
		t.Fatal("POST before authorization")
	}
	cfg.Active = true
	cfg.AuthorizeLab = true
	report, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, assessment := range report.ParameterAssessments {
		if assessment.Workflow == "r2-session-upload-progress" {
			found = true
			if assessment.Outcome != "observed" {
				t.Fatalf("unexpected assessment: %+v", assessment)
			}
		}
	}
	if !found {
	t.Fatalf("missing R2 assessment: hits=%d stats=%+v", hits, report.Stats)
}

if hits == 0 {
	t.Fatalf("R2 workflow was not exercised")
}

if report.Stats.RequestsTotal > cfg.MaxRequests {
	t.Fatalf("request budget exceeded: %+v", report.Stats)
}
	cfg.MaxRequests = 1
before := hits

_, err = Run(context.Background(), cfg)
if err != nil {
	t.Fatal(err)
}

if hits != before {
	t.Fatalf("over-budget R2 POST: before=%d after=%d", before, hits)
}
}
