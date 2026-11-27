package scanner

import (
	"context"
	"github.com/YOUR_USERNAME/php-assessment/internal/workflow"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestV066FirstClassDVRALabWorkflow(t *testing.T) {
	cases := []struct {
		name               string
		correctCredentials bool
		lowPage            bool
		expectedObserved   bool
	}{
		{"success", true, true, true},
		{"invalid_login", false, true, false},
		{"unverified_low", true, false, false},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("VULNORA_USERNAME", "admin")
			t.Setenv("VULNORA_PASSWORD", "password")
			sqlCalls, securityPOST := 0, 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/html")
				cookie, _ := r.Cookie("lab_session")
				authed := cookie != nil && cookie.Value == "ok"
				switch r.URL.Path {
				case "/dvwa/login.php":
					if r.Method == "POST" {
						r.ParseForm()
						if tt.correctCredentials && r.FormValue("username") == "admin" && r.FormValue("password") == "password" {
							http.SetCookie(w, &http.Cookie{Name: "lab_session", Value: "ok", Path: "/"})
						}
						return
					}
					w.Write([]byte(`<form method="post" action="login.php"><input type="text" name="username"><input type="password" name="password"><input type="submit" name="Login" value="Login"></form>`))
				case "/dvwa/index.php":
					if !authed {
						http.Redirect(w, r, "/dvwa/login.php", 302)
						return
					}
					w.Write([]byte("DVWA protected dashboard"))
				case "/dvwa/security.php":
					if !authed {
						http.Redirect(w, r, "/dvwa/login.php", 302)
						return
					}
					if r.Method == "POST" {
						securityPOST++
						r.ParseForm()
						if r.FormValue("security") != "low" {
							t.Error("wrong security setting")
						}
						return
					}
					if securityPOST > 0 && tt.lowPage {
						w.Write([]byte("Security level is low"))
						return
					}
					w.Write([]byte(`<form method="post" action="security.php"><select name="security"><option value="low">Low</option><option value="high" selected>High</option></select><input type="submit" name="seclev_submit" value="Submit"></form>Security level is high`))
				case "/dvwa/vulnerabilities/sqli/":
					if !authed {
						http.Redirect(w, r, "/dvwa/login.php", 302)
						return
					}
					if securityPOST == 0 || !tt.lowPage {
						t.Error("SQL requested before verified security")
						return
					}
					id := r.URL.Query().Get("id")
					if id == "" {
						w.Write([]byte(`<form method="get" action=""><input name="id" type="text"><input name="Submit" type="submit" value="Submit"></form>`))
						return
					}
					sqlCalls++
					if r.URL.Query().Get("Submit") != "Submit" {
						t.Error("submit control lost")
					}
					if id == "1" || id == "1' AND '1'='1" {
						w.Write([]byte("First name: Alice<br />Surname: Smith"))
					} else {
						w.Write([]byte("No record"))
					}
				default:
					w.WriteHeader(404)
				}
			}))
			defer server.Close()
			reg := workflow.DefaultRegistry()
			defs, err := workflow.Load(filepath.Join("..", "..", "examples", "first-class-dvwa"), reg)
			if err != nil || len(defs) != 1 {
				t.Fatalf("workflow load: %v", err)
			}
			cfg := Config{Target: server.URL + "/dvwa/", Scope: "path", Active: true, AuthorizeLab: true, DisableAutoProbes: true, MaxPages: 1, RulesDir: t.TempDir(), WorkflowDefinitions: defs}
			report, err := Run(context.Background(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			if tt.expectedObserved {
				if len(report.Observations) != 1 || sqlCalls != 4 || securityPOST != 1 {
					t.Fatalf("observations=%d sql=%d securitypost=%d errors=%v", len(report.Observations), sqlCalls, securityPOST, report.Errors)
				}
				finding := report.Observations[0]
				if strings.Contains(finding.URL, "?") || !strings.HasSuffix(finding.URL, "/dvwa/vulnerabilities/sqli/") {
					t.Fatalf("noncanonical URL: %s", finding.URL)
				}
				found := false
				for _, e := range finding.EvidenceRecords {
					if e.Operation == "verify.sql_semantic_controls" && e.SemanticRelationshipVerified {
						found = true
					}
				}
				if !found {
					t.Fatalf("missing semantic proof: %+v", finding.EvidenceRecords)
				}
			} else if len(report.Observations) != 0 || sqlCalls != 0 {
				t.Fatalf("workflow bypassed prerequisite: observations=%d sql=%d errors=%v", len(report.Observations), sqlCalls, report.Errors)
			}
		})
	}
}

func TestV066RequiresExplicitLabApprovalAndFixedWorkflow(t *testing.T) {
	defs, err := workflow.Load(filepath.Join("..", "..", "examples", "first-class-dvwa"), workflow.DefaultRegistry())
	if err != nil {
		t.Fatal(err)
	}
	for _, cfg := range []Config{
		{Target: "http://192.168.189.128/dvwa/", Active: true, Scope: "path"},
		{Target: "http://192.168.189.128/dvwa/", Active: true, AuthorizeLab: true, Scope: "host"},
		{Target: "http://192.168.189.128/dvwa/", AuthorizeLab: true, Scope: "path"},
		{Target: "http://example.com/dvwa/", AuthorizeLab: true, Active: true, Scope: "path"},
	} {
		cfg.WorkflowDefinitions = defs
		cfg.RulesDir = t.TempDir()
		if _, err := Run(context.Background(), cfg); err == nil {
			t.Fatal("unsafe lab approval accepted")
		}
	}
	tampered := defs[0]
	tampered.Steps = append([]workflow.Step(nil), defs[0].Steps...)
	tampered.Steps[9].Value = "1' OR '1'='1' -- -"
	if err := tampered.Validate(workflow.DefaultRegistry()); err == nil {
		t.Fatal("unapproved payload accepted")
	}
	_ = os.ErrNotExist
}
