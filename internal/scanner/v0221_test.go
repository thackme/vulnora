package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestV0221WorkflowSessionCookieIsolationAndOptIn(t *testing.T) {
	var mu sync.Mutex
	valid := map[string]bool{}
	next := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/lab/session.php" {
			fmt.Fprint(w, "PUBLIC")
			return
		}
		if r.Method == http.MethodPost {
			mu.Lock()
			next++
			id := fmt.Sprintf("private-token-%d", next)
			valid[id] = true
			mu.Unlock()
			http.SetCookie(w, &http.Cookie{Name: "PHPSESSID", Value: id, Path: "/lab/", HttpOnly: true})
			fmt.Fprint(w, "login-ok")
			return
		}
		c, e := r.Cookie("PHPSESSID")
		if e != nil {
			w.WriteHeader(401)
			fmt.Fprint(w, "NO")
			return
		}
		mu.Lock()
		ok := valid[c.Value]
		mu.Unlock()
		if !ok {
			w.WriteHeader(401)
			fmt.Fprint(w, "NO")
			return
		}
		fmt.Fprint(w, "protected")
	}))
	defer srv.Close()
	dir := t.TempDir()
	wf := `id: session-jar-test
name: workflow jar
kind: observation
severity: info
description: test
remediation: none
steps:
  - use: http.request
    method: POST
    path: ./session.php
    auth_context: workflow_session
    body: action=login
    save_as: login
  - use: http.request
    method: GET
    path: ./session.php
    auth_context: workflow_session
    save_as: after
  - use: response.body_contains
    input: after
    value: protected
    save_as: matched
result:
  confirmed_when: matched
  status: observed
`
	if err := os.WriteFile(filepath.Join(dir, "jar.yaml"), []byte(wf), 0600); err != nil {
		t.Fatal(err)
	}
	base := Config{Target: srv.URL + "/lab/", Scope: "path", RulesDir: t.TempDir(), WorkflowsDir: dir, MaxPages: 1}
	denied, err := Run(context.Background(), base)
	if err != nil {
		t.Fatal(err)
	}
	if len(denied.Observations) != 0 || denied.Stats.Errors == 0 {
		t.Fatalf("POST without active must fail closed: %+v", denied)
	}
	base.Active = true
	for i := 0; i < 2; i++ {
		report, err := Run(context.Background(), base)
		if err != nil {
			t.Fatal(err)
		}
		if len(report.Observations) != 1 || report.Stats.Errors != 0 {
			t.Fatalf("in-workflow cookie must work: %+v", report)
		}
		b, _ := json.Marshal(report)
		if strings.Contains(string(b), "private-token") {
			t.Fatal("report contains session token")
		}
	}
}
