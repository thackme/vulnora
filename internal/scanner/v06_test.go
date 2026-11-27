package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestWorkflowScanAndFIRegression(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Powered-By", "PHP/8.5.12")
		if r.URL.Path == "/fi/" {
			if r.URL.Query().Get("page") == "canary.txt" {
				w.Write([]byte("SAFE_Canary_1234567890"))
				return
			}
			w.Header().Set("Content-Type", "text/html")
			w.Write([]byte(`<a href="/fi/?page=default.php">test</a><form action="/fi/" method="get"><input name="page"></form>`))
			return
		}
		if r.URL.Path == "/phpinfo.php" {
			w.Write([]byte("PHP Version 8.5.12"))
			return
		}
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<a href="/fi/?page=default.php">test</a>`))
	}))
	defer srv.Close()
	checks := t.TempDir()
	workflows := t.TempDir()
	os.WriteFile(filepath.Join(workflows, "header.yaml"), []byte("id: header-check\nname: Header\nsteps:\n  - use: http.get\n    path: /\n    save_as: r\n  - use: response.header_contains\n    input: r\n    header: X-Powered-By\n    value: PHP\n    save_as: match\nresult:\n  confirmed_when: match\n  status: potential\n"), 0600)
	report, err := Run(context.Background(), Config{Target: srv.URL + "/", RulesDir: checks, WorkflowsDir: workflows, Active: true, FICanary: "canary.txt", FIMarker: "SAFE_Canary_1234567890", MaxPages: 10, Scope: "host"})
	if err != nil {
		t.Fatal(err)
	}
	if report.Stats.WorkflowRequests == 0 && len(report.RuleChecked) == 0 {
		t.Fatalf("workflow wasn't executed: %+v", report)
	}
	fi := 0
	header := 0
	for _, f := range report.Findings {
		if f.RuleID == "fi-canary" {
			fi++
		}
		if f.RuleID == "header-check" {
			header++
		}
	}
	if fi != 1 || header != 1 {
		t.Fatalf("expected 1 FI and 1 header, got fi=%d header=%d; %+v", fi, header, report.Findings)
	}
}
