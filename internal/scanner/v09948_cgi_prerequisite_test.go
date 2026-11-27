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

func TestCGIPrerequisiteScopeAndClassification(t *testing.T) {
	hits := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/php-cgi/php-cgi.exe" {
			hits++
			http.Error(w, "<b>Security Alert!</b>", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(200)
		w.Write([]byte("<html>PHP</html>"))
	}))
	defer server.Close()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "checks"), 0755); err != nil {
		t.Fatal(err)
	}
	workflows := filepath.Join("..", "..", "workflows")
	cfg := Config{Target: server.URL + "/mutillidae/", Scope: "path", RulesDir: filepath.Join(root, "checks"), WorkflowsDir: workflows, Timeout: 3 * time.Second, MaxRequests: 50, MaxPages: 1, DisableAutoProbes: true}
	baseline, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if baseline.CGIPrerequisite != nil || hits != 0 {
		t.Fatalf("unconfigured workflow made CGI request: %+v hits=%d", baseline.CGIPrerequisite, hits)
	}
	cfg.CGIURL = server.URL + "/php-cgi/php-cgi.exe"
	cfg.Active = true
	cfg.AuthorizeLab = true
	if _, err = Run(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "in-scope") {
		t.Fatalf("path boundary accepted CGI URL: %v", err)
	}
	cfg.Scope = "host"
	report, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if hits != 1 || report.CGIPrerequisite == nil || report.CGIPrerequisite.HTTPStatus != 500 || report.CGIPrerequisite.Outcome != "inconclusive" {
		t.Fatalf("unsafe CGI verdict or requests: %+v hits=%d", report.CGIPrerequisite, hits)
	}
	found := false
	for _, p := range report.ParameterAssessments {
		if p.Workflow == "r2-cgi-prerequisite" {
			found = true
			if p.Outcome != "inconclusive" {
				t.Fatalf("incorrect assessment %+v", p)
			}
		}
	}
	if !found {
		t.Fatalf("workflow did not produce parameter assessment")
	}
	// The CGI prerequisite must fit within the same active ceiling as other
	// authorized workflows, not only the total HTTP request ceiling.
	cfg.MaxActiveRequests = 1
	budgeted, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if budgeted.CGIPrerequisite == nil || budgeted.Stats.ActiveRequests > cfg.MaxActiveRequests {
		t.Fatalf("CGI active request budget not respected: report=%+v", budgeted.CGIPrerequisite)
	}
	cfg.MaxRequests = 1
	report, err = Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if hits != 2 || report.CGIPrerequisite != nil {
		t.Fatalf("request budget exceeded: %+v hits=%d", report.CGIPrerequisite, hits)
	}
}

func TestCGIPrerequisiteRequiresExplicitAuthorization(t *testing.T) {
	cfg := Config{Target: "http://127.0.0.1/mutillidae/", Scope: "host", CGIURL: "http://127.0.0.1/php-cgi/php-cgi.exe", MaxPages: 1, MaxRequests: 10, RulesDir: t.TempDir()}
	_, err := Run(context.Background(), cfg)
	if err == nil || !strings.Contains(err.Error(), "requires -active") {
		t.Fatalf("CGI request accepted without authorization: %v", err)
	}
}
