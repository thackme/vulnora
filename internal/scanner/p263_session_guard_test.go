package scanner

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"testing"
)

func TestP263SessionTerminatingPaths(t *testing.T) {
	for _, path := range []string{
		"/dvwa/logout.php",
		"/auth/logoff",
		"/account/sign-out",
		"/user/session_destroy.php",
		"/session/destroy-session",
	} {
		u, _ := url.Parse(path)
		if !sessionTerminatingURL(u) {
			t.Fatalf("unsafe path permitted: %s", path)
		}
	}

	for _, path := range []string{
		"/dvwa/",
		"/dvwa/vulnerabilities/sqli/",
		"/app/search.php",
	} {
		u, _ := url.Parse(path)
		if sessionTerminatingURL(u) {
			t.Fatalf("safe path blocked: %s", path)
		}
	}
}

func TestP263CrawlerPreservesSessionForSQL(t *testing.T) {
	logoutRequests := 0
	sqlRequests := 0
	sessionValid := true

	srv := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/app/logout.php" {
				logoutRequests++
				sessionValid = false
				http.Redirect(w, r, "/app/login.php", http.StatusFound)
				return
			}

			cookie, err := r.Cookie("lab_session")
			if err != nil || cookie.Value != "ok" || !sessionValid {
				http.Redirect(w, r, "/app/login.php", http.StatusFound)
				return
			}

			w.Header().Set("Content-Type", "text/html")

			switch r.URL.Path {
			case "/app/":
				fmt.Fprint(w, `<html>
                    <a href="/app/logout.php">Logout</a>
                    <a href="/app/search.php?id=1">Search</a>
                    </html>`)

			case "/app/search.php":
				fmt.Fprint(w, `<html>
                    <form method="GET" action="/app/search.php">
                    <input type="text" name="id">
                    <input type="submit" name="Submit" value="GoRead">
                    </form>`)

				if r.URL.Query().Get("Submit") != "GoRead" {
					return
				}

				sqlRequests++

				if r.URL.Query().Get("id") == "1' AND '1'='2" {
					fmt.Fprint(w, "NO RECORDS")
				} else {
					fmt.Fprint(w, "ONE RECORD")
				}

			default:
				http.NotFound(w, r)
			}
		},
	))
	defer srv.Close()

	cfg := Config{
		Target:            srv.URL + "/app/",
		Scope:             "path",
		Cookie:            "lab_session=ok",
		Active:            true,
		MaxPages:          5,
		MaxRequests:       20,
		DisableAutoProbes: true,
		RulesDir:          t.TempDir(),
		WorkflowsDir: filepath.Join(
			"..", "..", "workflows",
		),
		WorkflowIDs: []string{"generic-sql-get"},
	}

	report, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}

	if logoutRequests != 0 || !sessionValid {
		t.Fatalf("session invalidated: logout requests=%d", logoutRequests)
	}

	if sqlRequests != 6 {
		t.Fatalf("expected six SQL requests, got %d; assessments=%+v",
			sqlRequests, report.ParameterAssessments)
	}

	if len(report.Observations) != 1 {
		t.Fatalf("expected one SQL differential observation: %+v; errors=%v",
			report.Observations, report.Errors)
	}

	if len(report.Findings) != 0 {
		t.Fatal("SQL differential must not confirm exploitation")
	}
}
