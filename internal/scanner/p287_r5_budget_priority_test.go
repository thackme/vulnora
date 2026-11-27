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

// P287 exercises a full default catalog where SQL candidates are discovered
// before the explicitly approved, bounded R5 command workflow. Prior versions
// could consume 15 active requests on SQL and leave fewer than R5's seven.
func TestP287AuthorizedR5RetainsBudgetDuringAutomaticSQL(t *testing.T) {
	t.Setenv("VULNORA_SESSION_COOKIE", "PHPSESSID=fixture; security=low")
	commandPosts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/dvwa/":
			fmt.Fprint(w, `<a href="vulnerabilities/sqli/?id=1">SQL</a><a href="vulnerabilities/sqli_blind/?id=1">Blind</a><a href="security.php">Security</a>`)
		case "/dvwa/vulnerabilities/sqli/", "/dvwa/vulnerabilities/sqli_blind/":
			fmt.Fprint(w, `<form method="GET"><input name="id" value="1"><input type="submit" name="Submit" value="Submit"></form><pre>VULNORA_SQL_BASE</pre>`)
		case "/dvwa/security.php":
			fmt.Fprint(w, `<html><a href="logout.php">Logout</a>Security Level: <span>low</span></html>`)
		case "/dvwa/vulnerabilities/exec/":
			if r.Method == http.MethodGet {
				fmt.Fprint(w, `<form method="POST"><input name="ip"><input type="submit" name="Submit" value="Submit"></form>`)
				return
			}
			commandPosts++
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
	report, err := Run(context.Background(), Config{
		Target: server.URL + "/dvwa/", Scope: "path", Active: true, AuthorizeLab: true,
		DisableAutoProbes: true, MaxPages: 10, MaxRequests: 100,
		RulesDir: t.TempDir(), WorkflowsDir: filepath.Join("..", "..", "workflows"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.Stats.SQLControlGets == 0 {
		t.Fatalf("SQL candidate not exercised: %+v", report.Stats)
	}
	if commandPosts != 4 {
		t.Fatalf("R5 starved behind SQL: posts=%d active=%d; outcomes=%+v", commandPosts, report.Stats.ActiveRequests, report.WorkflowOutcomes)
	}
	if report.Stats.ActiveRequests > 20 || report.Stats.RequestsTotal > 100 {
		t.Fatalf("shared budget exceeded: %+v", report.Stats)
	}
}
