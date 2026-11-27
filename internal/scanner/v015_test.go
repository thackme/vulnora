package scanner

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestV015NamedContextsSeparatedAndNoSecretInReport(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/role-context.php":
			ck, _ := r.Cookie("vulnora_role")
			if ck == nil {
				http.Error(w, "denied", 401)
				return
			}
			switch ck.Value {
			case "analyst":
				w.Write([]byte("role_marker:analyst"))
			case "viewer":
				w.Write([]byte("role_marker:viewer"))
			default:
				http.Error(w, "denied", 401)
			}
		default:
			w.Write([]byte("lab homepage"))
		}
	}))
	defer srv.Close()
	dir := t.TempDir()
	workflowDir := filepath.Join(dir, "workflows")
	os.Mkdir(workflowDir, 0700)
	ruleDir := filepath.Join(dir, "rules")
	os.Mkdir(ruleDir, 0700)
	yaml := `id: compare-roles
name: Role check
kind: observation
severity: info
description: Authorized lab role comparison
remediation: None
steps:
  - use: http.request
    method: GET
    path: ./role-context.php
    auth_context: viewer
    save_as: baseline
  - use: http.request
    method: GET
    path: ./role-context.php
    auth_context: analyst
    save_as: candidate
  - use: response.role_marker_exclusive
    input: candidate
    baseline: baseline
    value: role_marker:analyst
    save_as: observed
result:
  confirmed_when: observed
  status: observed
`
	os.WriteFile(filepath.Join(workflowDir, "roles.yaml"), []byte(yaml), 0600)
	configFile := filepath.Join(dir, "contexts.json")
	os.WriteFile(configFile, []byte(`{"viewer":{"type":"cookie","cookie_env":"VULNORA_VIEWER_COOKIE"},"analyst":{"type":"cookie","cookie_env":"VULNORA_ANALYST_COOKIE"}}`), 0600)
	t.Setenv("VULNORA_VIEWER_COOKIE", "vulnora_role=viewer")
	t.Setenv("VULNORA_ANALYST_COOKIE", "vulnora_role=analyst")
	cfg := Config{Target: srv.URL + "/", RulesDir: ruleDir, WorkflowsDir: workflowDir, AuthContextsFile: configFile, Scope: "path", MaxPages: 1, Timeout: 2 * time.Second}
	report, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Observations) != 1 || len(report.Findings) != 0 {
		t.Fatalf("unexpected findings/observations: %+v", report)
	}
	raw, _ := json.Marshal(report)
	if strings.Contains(string(raw), "vulnora_role") || strings.Contains(string(raw), "VULNORA_ANALYST_COOKIE") {
		t.Fatal("credential leaked into report")
	}
	t.Setenv("VULNORA_ANALYST_COOKIE", "vulnora_role=viewer")
	negative, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(negative.Observations) != 0 {
		t.Fatalf("identical roles produced observation: %+v", negative.Observations)
	}
	cfg.AuthContextsFile = ""
	if _, err := Run(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "undefined auth context") {
		t.Fatalf("missing config should error: %v", err)
	}
}

func TestV015RejectsInvalidCredentialEnvWithoutDisclosingIt(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "context.json")
	os.WriteFile(p, []byte(`{"analyst":{"type":"cookie","cookie_env":"VULNORA_ANALYST_COOKIE"}}`), 0600)
	t.Setenv("VULNORA_ANALYST_COOKIE", "secret\r\nInjected: yes")
	_, err := loadNamedContexts(p)
	if err == nil || strings.Contains(err.Error(), "secret") {
		t.Fatalf("invalid credential accepted or exposed: %v", err)
	}
}
