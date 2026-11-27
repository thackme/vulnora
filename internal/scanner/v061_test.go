package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFixture(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestCrossRuleDedupAndRequestCount(t *testing.T) {
	totalRequests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		totalRequests++
		w.Header().Set("X-Powered-By", "PHP/8.5.12")
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/phpinfo.php" {
			w.Write([]byte("PHP Version 8.5.12 - phpinfo() - Configuration"))
			return
		}
		w.Write([]byte("<html><body>Home</body></html>"))
	}))
	defer srv.Close()
	rules := t.TempDir()
	workflows := t.TempDir()
	writeFixture(t, rules, "header.json", `{"id":"php-version-header","name":"PHP technology disclosure","severity":"info","path":"/","header":"X-Powered-By","contains":"PHP"}`)
	writeFixture(t, rules, "info.json", `{"id":"phpinfo-exposed","name":"Potential phpinfo","severity":"medium","path":"/phpinfo.php","contains":"PHP Version"}`)
	writeFixture(t, workflows, "header.yaml", "id: php-header-workflow\nname: PHP header\nsteps:\n  - use: http.get\n    path: ./\n    save_as: response\n  - use: response.header_contains\n    input: response\n    header: X-Powered-By\n    value: PHP\n    save_as: matched\nresult:\n  confirmed_when: matched\n  status: potential\n")
	writeFixture(t, workflows, "info.json", `{"id":"phpinfo-workflow","name":"PHP info","steps":[{"use":"http.get","path":"./phpinfo.php","save_as":"r"},{"use":"response.body_contains","input":"r","value":"PHP Version","save_as":"m"}],"result":{"confirmed_when":"m","status":"potential"}}`)
	report, err := Run(context.Background(), Config{Target: srv.URL + "/", RulesDir: rules, WorkflowsDir: workflows, MaxPages: 1})
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Findings) != 2 {
		t.Fatalf("expected 2 unique observations, got %d: %+v", len(report.Findings), report.Findings)
	}
	if report.Stats.RequestsTotal != totalRequests {
		t.Fatalf("total=%d actual=%d", report.Stats.RequestsTotal, totalRequests)
	}
	if report.Stats.WorkflowsExecuted != 2 || report.Stats.WorkflowsSkipped != 0 {
		t.Fatalf("workflow stats %+v", report.Stats)
	}
	if report.Status != "completed" {
		t.Fatalf("unexpected status %s: %+v", report.Status, report.Errors)
	}
}

func TestScopeSkipAndRelativeWorkflow(t *testing.T) {
	seenRoot := false
	seenScoped := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			seenRoot = true
		}
		if r.URL.Path == "/fi/check.php" {
			seenScoped = true
		}
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte("TEST CANARY RESPONSE"))
	}))
	defer srv.Close()
	workflows := t.TempDir()
	writeFixture(t, workflows, "skip.yaml", "id: skip-root\nname: Out of scope\nsteps:\n  - use: http.get\n    path: /\n    save_as: response\n  - use: response.body_contains\n    input: response\n    value: TEST\n    save_as: matched\nresult:\n  confirmed_when: matched\n  status: potential\n")
	writeFixture(t, workflows, "relative.json", `{"id":"relative","name":"relative","steps":[{"use":"http.get","path":"./check.php","save_as":"r"},{"use":"response.body_contains","input":"r","value":"TEST","save_as":"b"}],"result":{"confirmed_when":"b","status":"potential"}}`)
	report, err := Run(context.Background(), Config{Target: srv.URL + "/fi/", Scope: "path", RulesDir: t.TempDir(), WorkflowsDir: workflows, MaxPages: 1})
	if err != nil {
		t.Fatal(err)
	}
	if report.Status != "completed" || len(report.Errors) != 0 {
		t.Fatalf("unexpected partial %+v", report)
	}
	if report.Stats.WorkflowsSkipped != 1 || report.Stats.WorkflowsExecuted != 1 {
		t.Fatalf("workflow stats: %+v", report.Stats)
	}
	if len(report.SkippedWorkflows) != 1 || report.SkippedWorkflows[0].Reason != "outside selected scope" {
		t.Fatalf("skip details: %+v", report.SkippedWorkflows)
	}
	if seenRoot || !seenScoped {
		t.Fatalf("root requested %v scoped requested %v", seenRoot, seenScoped)
	}
	if len(report.Findings) != 1 || !strings.Contains(report.Findings[0].URL, "/fi/check.php") {
		t.Fatalf("unexpected findings %+v", report.Findings)
	}
}

func TestRedirectCount(t *testing.T) {
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/home", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte("<p>home</p>"))
	}))
	defer srv.Close()
	report, err := Run(context.Background(), Config{Target: srv.URL + "/", RulesDir: t.TempDir(), WorkflowsDir: t.TempDir(), MaxPages: 1})
	if err != nil {
		t.Fatal(err)
	}
	if requests != 2 || report.Stats.RequestsTotal != 2 {
		t.Fatalf("requests observed=%d reported=%d", requests, report.Stats.RequestsTotal)
	}
}
