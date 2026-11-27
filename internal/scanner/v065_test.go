package scanner

import (
	"context"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"github.com/YOUR_USERNAME/php-assessment/internal/workflow"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func authWorkflow() workflow.Definition {
	return workflow.Definition{ID: "v065-login-test", Name: "Login observation", Kind: "observation", Steps: []contract.Step{
		{Use: "auth.form_login", Path: "./auth-session/login.php", AuthContext: "workflow_session", SaveAs: "login"},
		{Use: "auth.verify_session", Path: "./auth-session/protected.php", Input: "login", AuthContext: "workflow_session", Value: "VULNORA_AUTHENTICATED_LAB_MARKER", SaveAs: "verified"},
	}, Result: workflow.Result{ConfirmedWhen: "verified", Status: "observed"}}
}
func TestV065IsolatedAuthSessionEndToEnd(t *testing.T) {
	t.Setenv("VULNORA_USERNAME", "demo")
	t.Setenv("VULNORA_PASSWORD", "secret")
	loginRequests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/auth-session/login.php":
			if r.Method == "POST" {
				loginRequests++
				if r.FormValue("username") == "demo" && r.FormValue("password") == "secret" && r.FormValue("Login") == "Login" {
					http.SetCookie(w, &http.Cookie{Name: "lab_session", Value: "active", Path: "/"})
					http.Redirect(w, r, "/auth-session/protected.php", http.StatusFound)
					return
				}
				w.WriteHeader(403)
				return
			}
			w.Write([]byte(`<form method="post" action="login.php"><input type="text" name="username"><input type="password" name="password"><input type="submit" name="Login" value="Login"></form>`))
		case "/auth-session/protected.php":
			c, err := r.Cookie("lab_session")
			if err != nil || c.Value != "active" {
				http.Redirect(w, r, "/auth-session/login.php", http.StatusFound)
				return
			}
			w.Write([]byte("VULNORA_AUTHENTICATED_LAB_MARKER"))
		default:
			w.Write([]byte("<html>public</html>"))
		}
	}))
	defer server.Close()
	report, err := Run(context.Background(), Config{Target: server.URL + "/", Scope: "path", RulesDir: t.TempDir(), Active: true, DisableAutoProbes: true, MaxPages: 1, WorkflowDefinitions: []workflow.Definition{authWorkflow()}})
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Observations) != 1 || report.AuthStatus != "isolated_workflow_session_verified" || loginRequests != 1 {
		t.Fatalf("unexpected session result: obs=%d status=%s post=%d errors=%v", len(report.Observations), report.AuthStatus, loginRequests, report.Errors)
	}
	if !strings.HasSuffix(report.Observations[0].URL, "/auth-session/protected.php") {
		t.Fatalf("wrong attributed URL %s", report.Observations[0].URL)
	}
	if strings.Contains(report.Observations[0].Evidence, "secret") {
		t.Fatal("credential leaked")
	}
}
func TestV065RejectsNetworkAndMissingActiveBeforeRequests(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls++ }))
	defer server.Close()
	for _, cfg := range []Config{
		{Target: server.URL, Active: false},
		{Target: "http://192.168.189.128/dvwa/", Active: true},
	} {
		cfg.RulesDir = t.TempDir()
		cfg.WorkflowDefinitions = []workflow.Definition{authWorkflow()}
		_, err := Run(context.Background(), cfg)
		if err == nil || !strings.Contains(err.Error(), "first-class authentication operations require") {
			t.Fatalf("expected authorization rejection: %v", err)
		}
	}
	if calls != 0 {
		t.Fatalf("unexpected network requests %d", calls)
	}
}
