package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/YOUR_USERNAME/php-assessment/internal/scanner"
)

func TestAutomaticDVWAFIAddsOneBoundedFinding(t *testing.T) {
	const css = "div#container {\ndiv.vulnerable_code_area {"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=UTF-8")
		if r.URL.Path == "/dvwa/security.php" {
			fmt.Fprint(w, `<a href="/dvwa/logout.php">logout</a>Security Level: <em>low</em>`)
			return
		}
		if r.URL.Path != "/dvwa/vulnerabilities/fi/" {
			t.Errorf("unexpected path %s", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		switch r.URL.Query().Get("page") {
		case "include.php":
			fmt.Fprint(w, `<h1>Vulnerability: File Inclusion</h1><a href="?page=file1.php">1</a><a href="?page=file2.php">2</a>`)
		case "file1.php":
			fmt.Fprint(w, "<h3>File 1</h3>")
		case "file2.php":
			fmt.Fprint(w, "<h3>File 2</h3>")
		case "../../dvwa/css/main.css":
			fmt.Fprint(w, css)
		case "../../dvwa/css/vulnora-approved-missing-control.css":
			fmt.Fprint(w, "missing")
		default:
			t.Errorf("unexpected candidate")
		}
	}))
	defer srv.Close()
	t.Setenv("VULNORA_DVWA_FI_ADAPTER_TEST_COOKIE", "PHPSESSID=example; security=low")
	report := scanner.Report{Target: srv.URL + "/dvwa/", Status: "completed"}
	plan := autoDVWAPlan{Enabled: true, Security: "low"}
	runAutomaticDVWAFI(context.Background(), &report, plan, "VULNORA_DVWA_FI_ADAPTER_TEST_COOKIE", 2*time.Second)
	if len(report.Findings) != 1 || report.Findings[0].RuleID != "dvwa-automatic-r1-r7" || report.Findings[0].Status != "confirmed" || report.Findings[0].VerifiedEffect == "" || report.Findings[0].CVSSNotScoredReason == "" {
		t.Fatalf("finding mismatch %+v", report.Findings)
	}
	if len(report.ParameterAssessments) != 2 || report.ParameterAssessments[0].Outcome != "controlled_file_inclusion_verified" || report.ParameterAssessments[1].Outcome != "controlled_path_traversal_verified" {
		t.Fatalf("outcomes missing %+v", report.ParameterAssessments)
	}
	if report.Stats.RequestsTotal != 7 || report.Stats.ActiveRequests != 7 || report.Stats.WorkflowRequests != 7 || report.Stats.WorkflowsExecuted != 1 {
		t.Fatalf("stats wrong %+v", report.Stats)
	}
}
func TestAutoDVWAFIBudgetSelectionRequiresFullReservation(t *testing.T) {
	p := autoDVWAPlan{BrowserXSS: true}
	if got := p.ReservedRequests(); got != 25 {
		t.Fatalf("reservation %d expected 25", got)
	}
	p.BrowserXSS = false
	if got := p.ReservedRequests(); got != 25 {
		t.Fatalf("reservation %d expected 25", got)
	}
}
