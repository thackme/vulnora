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

const publicPHPInfoWorkflow = `{"id":"phpinfo-workflow","name":"Public PHP configuration information disclosure","severity":"medium","steps":[{"use":"http.request","method":"GET","auth_context":"anonymous","path":"./phpinfo.php","save_as":"page"},{"use":"response.phpinfo_public","input":"page","save_as":"public"}],"result":{"confirmed_when":"public","status":"confirmed"}}`

func TestPatch14PHPInfoPublicIsolationAndOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name     string
		status   int
		body     string
		cookie   string
		expected string
		redirect bool
	}{
		{name: "public", status: 200, body: "<html>PHP Version 8.2.12 phpinfo() Server API</html>", cookie: "session=private", expected: "public_exposure_confirmed"},
		{name: "redirect", status: 302, redirect: true, cookie: "session=private", expected: "not_observed"},
		{name: "forbidden", status: 403, expected: "not_observed"},
		{name: "notfound", status: 404, expected: "not_observed"},
		{name: "generic_marker", status: 200, body: "<html>PHP Version 8.2.12</html>", expected: "inconclusive"},
		{name: "server_error", status: 500, expected: "inconclusive"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requests := 0
			sawCookie := false
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/site/phpinfo.php" {
					requests++
					if r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
						sawCookie = true
					}
					if tc.redirect {
						http.Redirect(w, r, "/site/login", 302)
						return
					}
					w.Header().Set("Content-Type", "text/html; charset=utf-8")
					w.WriteHeader(tc.status)
					w.Write([]byte(tc.body))
					return
				}
				if r.URL.Path == "/site/login" {
					w.Write([]byte("login"))
					return
				}
				w.Header().Set("Content-Type", "text/html")
				w.Write([]byte("<html>root</html>"))
			}))
			defer srv.Close()
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "phpinfo.json"), []byte(publicPHPInfoWorkflow), 0600); err != nil {
				t.Fatal(err)
			}
			report, err := Run(context.Background(), Config{Target: srv.URL + "/site/", Scope: "path", RulesDir: t.TempDir(), WorkflowsDir: dir, MaxPages: 1, MaxRequests: 8, Cookie: tc.cookie})
			if err != nil {
				t.Fatal(err)
			}
			if requests != 1 || sawCookie {
				t.Fatalf("anonymous requests=%d leaked cookies=%t", requests, sawCookie)
			}
			found := false
			for _, a := range report.ParameterAssessments {
				if a.Workflow == "phpinfo-workflow" {
					found = true
					if a.Outcome != tc.expected {
						t.Fatalf("outcome=%s want=%s reason=%s", a.Outcome, tc.expected, a.Reason)
					}
				}
			}
			if !found {
				t.Fatalf("missing assessment: %+v", report.ParameterAssessments)
			}
			count := 0
			for _, f := range report.Findings {
				if f.RuleID == "phpinfo-workflow" {
					count++
					if f.Status != "confirmed" || tc.expected != "public_exposure_confirmed" {
						t.Fatalf("unexpected finding: %+v", f)
					}
				}
			}
			if (count == 1) != (tc.expected == "public_exposure_confirmed") {
				t.Fatalf("finding count=%d for %s", count, tc.expected)
			}
			if strings.Contains(strings.Join(report.Errors, " "), "cookie") {
				t.Fatalf("potential credential leak: %+v", report.Errors)
			}
		})
	}
}

func TestPatch14PHPInfoWorkflowScopeAndBudget(t *testing.T) {
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte("PHP Version 8.2.12 phpinfo() Server API"))
	}))
	defer srv.Close()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "phpinfo.json"), []byte(publicPHPInfoWorkflow), 0600); err != nil {
		t.Fatal(err)
	}
	report, err := Run(context.Background(), Config{Target: srv.URL + "/other/", Scope: "path", RulesDir: t.TempDir(), WorkflowsDir: dir, MaxPages: 1, MaxRequests: 1})
	if err != nil {
		t.Fatal(err)
	}
	if requests != 1 || report.Stats.RequestsTotal != 1 {
		t.Fatalf("budget violated: req=%d stats=%+v", requests, report.Stats)
	}
	if report.Stats.WorkflowRequests != 0 {
		t.Fatalf("budget exhausted but workflow sent requests: %+v", report.Stats)
	}
	report, err = Run(context.Background(), Config{Target: srv.URL + "/other/", Scope: "path", RulesDir: t.TempDir(), WorkflowsDir: dir, MaxPages: 1, MaxRequests: 2})
	if err != nil {
		t.Fatal(err)
	}
	if requests > 3 {
		t.Fatalf("request count exceeds 1+2: %d", requests)
	}
}
