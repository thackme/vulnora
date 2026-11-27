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

const v011RequestWorkflow = `id: v011-post
name: Authorized lab POST check
severity: info
description: Checks a local echo endpoint with an opt-in POST.
steps:
  - use: http.request
    method: POST
    path: ./echo
    header: Content-Type
    value: application/x-www-form-urlencoded
    body: message=VULNORA_SAFE
    save_as: response
  - use: response.body_contains
    input: response
    value: VULNORA_SAFE
    save_as: match
result:
  confirmed_when: match
  status: potential
`

func TestV011RequestPOSTRequiresActive(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/lab/echo" {
			calls++
			if r.Method != "POST" || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || r.Header.Get("Cookie") != "session=localtest" {
				t.Errorf("unexpected request: %s %#v", r.Method, r.Header)
			}
			b := make([]byte, 4096)
			n, _ := r.Body.Read(b)
			fmt.Fprint(w, string(b[:n]))
			return
		}
		fmt.Fprint(w, "HOME")
	}))
	defer srv.Close()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "request.yaml"), []byte(v011RequestWorkflow), 0600); err != nil {
		t.Fatal(err)
	}
	base := Config{Target: srv.URL + "/lab/", Scope: "path", WorkflowsDir: dir, RulesDir: t.TempDir(), Cookie: "session=localtest"}
	negative, err := Run(context.Background(), base)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 0 || len(negative.Findings) != 0 {
		t.Fatalf("POST should be gated by -active: calls=%d findings=%+v", calls, negative.Findings)
	}
	base.Active = true
	positive, err := Run(context.Background(), base)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 || positive.Stats.RequestsTotal < 2 || positive.Stats.ActiveRequests < 1 {
		t.Fatalf("POST missing: calls=%d stats=%+v errors=%v", calls, positive.Stats, positive.Errors)
	}
	if len(positive.Findings) != 1 || positive.Findings[0].RuleID != "v011-post" {
		t.Fatalf("unexpected findings %+v errors %v", positive.Findings, positive.Errors)
	}
}
func TestV011RequestScopeBlocksCrossOrigin(t *testing.T) {
	outsider := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("out of scope HTTP request") }))
	defer outsider.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "HOME") }))
	defer srv.Close()
	dir := t.TempDir()
	wf := strings.Replace(v011RequestWorkflow, "./echo", outsider.URL+"/echo", 1)
	if err := os.WriteFile(filepath.Join(dir, "request.yaml"), []byte(wf), 0600); err != nil {
		t.Fatal(err)
	}
	report, err := Run(context.Background(), Config{Target: srv.URL + "/lab/", Scope: "path", WorkflowsDir: dir, RulesDir: t.TempDir(), Active: true})
	// Absolute paths in declarative files fail validation, never causing HTTP requests.
	if err == nil && len(report.Findings) != 0 {
		t.Fatalf("out-of-scope workflow generated a finding: %+v", report.Findings)
	}
}
