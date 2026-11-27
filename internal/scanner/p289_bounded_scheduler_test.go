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

	"github.com/YOUR_USERNAME/php-assessment/internal/workflow"
)

func p289CatalogSubset(t *testing.T, names ...string) string {
	t.Helper()
	dir := t.TempDir()
	for _, name := range names {
		b, err := os.ReadFile(filepath.Join("..", "..", "workflows", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := workflow.Load(dir, workflow.DefaultRegistry()); err != nil {
		t.Fatal(err)
	}
	return dir
}

// A GET SQL candidate must not consume the final three HTTP slots belonging
// to the already-authorized, fixed-cost upload operator. No workflow ID filter.
func TestP289AutomaticR3ReservationProtectsInertControls(t *testing.T) {
	t.Setenv("VULNORA_R3_UPLOAD_APPROVED", "YES")
	posts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch {
		case r.URL.Path == "/mutillidae/":
			fmt.Fprint(w, `<a href="index.php?id=1">details</a>`)
		case r.URL.Path == "/mutillidae/index.php" && r.URL.Query().Get("page") == "upload-file.php":
			if r.Method == http.MethodGet {
				fmt.Fprint(w, `<p>Security Level: 5</p><form method="POST" enctype="multipart/form-data" action="index.php?page=upload-file.php"><input type="file" name="filename"><input type="submit" name="upload-file-php-submit-button" value="Upload"></form>`)
				return
			}
			posts++
			if err := r.ParseMultipartForm(4096); err != nil {
				t.Error(err)
				return
			}
			_, header, err := r.FormFile("filename")
			if err != nil {
				t.Error(err)
				return
			}
			if strings.HasSuffix(header.Filename, ".png") {
				fmt.Fprintf(w, "File moved to /temporary/%s", header.Filename)
			} else {
				fmt.Fprint(w, "File extension .invalidext not allowed")
			}
		case r.URL.Path == "/mutillidae/index.php":
			fmt.Fprint(w, `<form method="GET"><input name="id" value="1"></form><pre>static</pre>`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	dir := p289CatalogSubset(t, "generic-sql-get.yaml", "r3-mutillidae-upload-bounded.json")
	report, err := Run(context.Background(), Config{
		Target: srv.URL + "/mutillidae/", Scope: "path", Active: true, AuthorizeLab: true,
		Cookie: "PHPSESSID=localtest; security=high", MaxPages: 2, MaxRequests: 8,
		DisableAutoProbes: true, WorkflowsDir: dir, RulesDir: t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if posts != 2 {
		t.Fatalf("bounded R3 posts=%d; outcomes=%+v; stats=%+v", posts, report.WorkflowOutcomes, report.Stats)
	}
	if report.Stats.RequestsTotal > 8 || report.Stats.ActiveRequests > 20 {
		t.Fatalf("budget overrun %+v", report.Stats)
	}
	found := false
	for _, a := range report.ParameterAssessments {
		if a.Workflow == "r3-mutillidae-upload-bounded" {
			found = true
			if a.Outcome != "policy_controls_observed" {
				t.Fatalf("R3 controls: %+v", a)
			}
		}
	}
	if !found {
		t.Fatalf("missing R3 assessment: %+v", report.WorkflowOutcomes)
	}
}

func TestP289R3AuthorizationDoesNotReserveBudget(t *testing.T) {
	t.Setenv("VULNORA_R3_UPLOAD_APPROVED", "")
	posts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			posts++
		}
		fmt.Fprint(w, `<a href="index.php?id=1">detail</a>`)
	}))
	defer srv.Close()
	report, err := Run(context.Background(), Config{
		Target: srv.URL + "/mutillidae/", Scope: "path", Active: true, AuthorizeLab: true,
		Cookie: "PHPSESSID=test", MaxPages: 2, MaxRequests: 8, DisableAutoProbes: true,
		WorkflowsDir: p289CatalogSubset(t, "generic-sql-get.yaml", "r3-mutillidae-upload-bounded.json"), RulesDir: t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if posts != 0 {
		t.Fatalf("unauthorized POST: %d", posts)
	}
	skipped := false
	for _, s := range report.SkippedWorkflows {
		if s.ID == "r3-mutillidae-upload-bounded" && strings.Contains(s.Reason, "APPROVED") {
			skipped = true
		}
	}
	if !skipped {
		t.Fatalf("missing R3 denial: %+v", report.SkippedWorkflows)
	}
}

// The approved, disposable session fixture receives its full six-request
// allowance. This is an application-state control, not a vulnerability finding.
func TestP289AutomaticR8LifecycleRemainsBounded(t *testing.T) {
	t.Setenv("VULNORA_R8_LIFECYCLE_APPROVED", "YES")
	sessions := make(map[string]bool)
	counter := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/r8-session-fixture.php" {
			http.NotFound(w, r)
			return
		}
		c, _ := r.Cookie("VULNORA_R8_SID")
		id := ""
		if c != nil {
			id = c.Value
		}
		if id == "" {
			counter++
			id = fmt.Sprintf("session-%d", counter)
			http.SetCookie(w, &http.Cookie{Name: "VULNORA_R8_SID", Value: id, Path: "/"})
		}
		switch r.URL.Query().Get("action") {
		case "login":
			if r.Method != http.MethodPost {
				w.WriteHeader(405)
				return
			}
			counter++
			next := fmt.Sprintf("session-%d", counter)
			delete(sessions, id)
			sessions[next] = true
			http.SetCookie(w, &http.Cookie{Name: "VULNORA_R8_SID", Value: next, Path: "/"})
			fmt.Fprint(w, "VULNORA_R8_LOGIN_SUCCESS")
		case "logout":
			if r.Method != http.MethodPost {
				w.WriteHeader(405)
				return
			}
			delete(sessions, id)
			http.SetCookie(w, &http.Cookie{Name: "VULNORA_R8_SID", Value: "", Path: "/", MaxAge: -1})
			fmt.Fprint(w, "VULNORA_R8_LOGOUT_SUCCESS")
		default:
			if !sessions[id] {
				w.WriteHeader(401)
				fmt.Fprint(w, "DENIED")
				return
			}
			fmt.Fprint(w, "VULNORA_R8_AUTHORIZED_MARKER")
		}
	}))
	defer srv.Close()
	report, err := Run(context.Background(), Config{
		Target: srv.URL + "/r8-session-fixture.php", Scope: "path", Active: true, AuthorizeLab: true,
		MaxPages: 1, MaxRequests: 8, DisableAutoProbes: true,
		WorkflowsDir: p289CatalogSubset(t, "r8-controlled-session-lifecycle.json"), RulesDir: t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	success := false
	for _, a := range report.ParameterAssessments {
		if a.Workflow == "r8-controlled-session-lifecycle" && a.Outcome == "controls_observed" {
			success = true
		}
	}
	if !success {
		t.Fatalf("R8 fixture not assessed: %+v, errors=%v", report.ParameterAssessments, report.Errors)
	}
	if report.Stats.ActiveRequests != 7 || report.Stats.RequestsTotal > 8 {
		t.Fatalf("R8 budget %+v", report.Stats)
	}
	for _, f := range report.Findings {
		if strings.HasPrefix(f.RuleID, "r8-") {
			t.Fatalf("R8 controls became vulnerability finding: %+v", f)
		}
	}
}

// R4 has no approved mutation operator. A form that does not expose a
// serialized-input surface must remain unassessed and generate zero POSTs.
func TestP289R4SecureNegativeHasNoActiveSubmission(t *testing.T) {
	posts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			posts++
			http.Error(w, "method not allowed", 405)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<form method="POST" action="/submit"><input name="query"></form>`)
	}))
	defer srv.Close()
	report, err := Run(context.Background(), Config{
		Target: srv.URL + "/", Scope: "path", Active: true, DisableAutoProbes: true, MaxPages: 1, MaxRequests: 20,
		RulesDir: t.TempDir(), WorkflowsDir: p289CatalogSubset(t, "r4-serialization-input-surface.json"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if posts != 0 || report.Stats.ActiveRequests != 0 {
		t.Fatalf("R4 unauthorized mutation: posts=%d stats=%+v", posts, report.Stats)
	}
	seen := false
	for _, item := range report.WorkflowOutcomes {
		if item.ID == "r4-serialization-input-surface" {
			seen = true
			if item.Outcome != "not_assessed" {
				t.Fatalf("R4 negative classified %s", item.Outcome)
			}
		}
	}
	if !seen {
		t.Fatal("R4 missing from workflow ledger")
	}
	for _, f := range report.Findings {
		if f.RuleID == "r4-serialization-input-surface" {
			t.Fatal("R4 surface became vulnerability")
		}
	}
}
