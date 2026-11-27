package scanner

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

// The default catalog must always account for R5, but must never send a POST
// without explicit authorization and an authenticated private DVWA context.
func TestV09948R5DefaultCatalogFailsClosed(t *testing.T) {
	posts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			posts++
		}
		fmt.Fprint(w, `<html>private fixture</html>`)
	}))
	defer server.Close()
	r, err := Run(context.Background(), Config{
		Target: server.URL + "/dvwa/", Scope: "path", Active: true, AuthorizeLab: false,
		DisableAutoProbes: true, MaxPages: 1, MaxRequests: 20, RulesDir: t.TempDir(), WorkflowsDir: filepath.Join("..", "..", "workflows"),
	})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, row := range r.WorkflowOutcomes {
		if row.ID == "r5-dvwa-command-bounded" {
			found = true
			if row.Outcome != "not_assessed" || !strings.Contains(row.Reason, "-authorize-lab") {
				t.Fatalf("R5 incorrectly executed: %+v", row)
			}
		}
	}
	if !found || posts != 0 {
		t.Fatalf("R5 not accounted for safely: found=%v posts=%d", found, posts)
	}
}

func TestV09948R5AutomaticRunsBoundedApprovedDVWA(t *testing.T) {
	t.Setenv("VULNORA_SESSION_COOKIE", "PHPSESSID=fixture; security=low")
	cmdPosts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/dvwa/":
			fmt.Fprint(w, `<html><a href="security.php">Security</a></html>`)
		case "/dvwa/security.php":
			fmt.Fprint(w, `<html><a href="logout.php">Logout</a>Security Level: <span>low</span></html>`)
		case "/dvwa/vulnerabilities/exec/":
			if r.Method == http.MethodGet {
				fmt.Fprint(w, `<form method="POST" action=""><input type="text" name="ip"><input type="submit" name="Submit" value="Submit"></form>`)
				return
			}
			cmdPosts++
			if err := r.ParseForm(); err != nil {
				t.Error(err)
			}
			payload := r.PostForm.Get("ip")
			output := "Pinging 127.0.0.1 with 32 bytes of data:\r\nReply from 127.0.0.1: bytes=32 time=1ms TTL=128"
			if i := strings.Index(payload, "echo VULNORA_CMD_"); i >= 0 {
				output += "\r\n" + strings.TrimSpace(payload[i+len("echo "):])
			}
			fmt.Fprintf(w, "<pre>%s</pre>", output)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	r, err := Run(context.Background(), Config{
		Target: server.URL + "/dvwa/", Scope: "path", Active: true, AuthorizeLab: true,
		DisableAutoProbes: true, MaxPages: 1, MaxRequests: 20, RulesDir: t.TempDir(), WorkflowsDir: filepath.Join("..", "..", "workflows"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if cmdPosts != 4 {
		t.Fatalf("expected exactly four bounded command-control POSTs, got %d; %+v; rows=%+v; assessments=%+v", cmdPosts, r.Stats, r.WorkflowOutcomes, r.ParameterAssessments)
	}
	found, outcome := false, ""
	for _, row := range r.WorkflowOutcomes {
		if row.ID == "r5-dvwa-command-bounded" {
			found = true
			outcome = row.Outcome
		}
	}
	if !found || outcome != "result_observed" {
		t.Fatalf("R5 not confirmed in automatic default scan: found=%v outcome=%s %+v", found, outcome, r.WorkflowOutcomes)
	}
	if r.Stats.RequestsTotal > 20 || r.Stats.WorkflowRequests < 7 {
		t.Fatalf("incorrect shared budget accounting: %+v", r.Stats)
	}
	count := 0
	for _, f := range r.Findings {
		if f.RuleID == "r5-dvwa-command-bounded" && f.Status == "confirmed" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("R5 finding missing: %+v", r.Findings)
	}
}

func TestV09948R5BudgetFailsClosed(t *testing.T) {
	t.Setenv("VULNORA_SESSION_COOKIE", "PHPSESSID=fixture; security=low")
	posts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			posts++
		}
		fmt.Fprint(w, "<html>ok</html>")
	}))
	defer srv.Close()
	r, err := Run(context.Background(), Config{Target: srv.URL + "/dvwa/", Scope: "path", Active: true, AuthorizeLab: true, DisableAutoProbes: true, MaxPages: 1, MaxRequests: 3, RulesDir: t.TempDir(), WorkflowsDir: filepath.Join("..", "..", "workflows")})
	if err != nil {
		t.Fatal(err)
	}
	if posts != 0 {
		t.Fatal("R5 POST sent with insufficient budget")
	}
	found := false
	for _, row := range r.WorkflowOutcomes {
		if row.ID == "r5-dvwa-command-bounded" && row.Outcome == "not_assessed" && strings.Contains(row.Reason, "budget") {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing R5 budget skip: %+v", r.WorkflowOutcomes)
	}
}
