package scanner

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestP253SQLGETRejectsLoginRedirect(t *testing.T) {
	endpointRequests := 0
	loginRequests := 0

	server := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/index.php":
				endpointRequests++

				// Crawler request and workflow baseline succeed.
				// The next SQL control must not follow this redirect.
				if endpointRequests >= 3 {
					http.Redirect(
						w, r, "/login.php", http.StatusFound,
					)
					return
				}

				w.Header().Set("Content-Type", "text/html")
				fmt.Fprint(w, "<html>ONE RECORD</html>")

			case "/login.php":
				loginRequests++
				w.Header().Set("Content-Type", "text/html")
				fmt.Fprint(w, "<html>LOGIN PAGE</html>")

			default:
				http.NotFound(w, r)
			}
		},
	))
	defer server.Close()

	cfg := Config{
		Target:            server.URL + "/index.php?id=1",
		Scope:             "path",
		MaxPages:          1,
		MaxRequests:       12,
		Active:            true,
		DisableAutoProbes: true,
		RulesDir:          t.TempDir(),
		WorkflowsDir: filepath.Join(
			"..", "..", "workflows",
		),
		WorkflowIDs: []string{"generic-sql-get"},
	}

	report, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatalf("scanner failed: %v", err)
	}

	if endpointRequests < 3 {
		t.Fatalf(
			"SQL control redirect was not exercised: %d requests",
			endpointRequests,
		)
	}

	if loginRequests != 0 {
		t.Fatalf(
			"SQL GET followed login redirect %d times",
			loginRequests,
		)
	}

	if len(report.Observations) != 0 {
		t.Fatalf(
			"redirect created false SQL observation: %+v",
			report.Observations,
		)
	}

	for _, item := range report.ParameterAssessments {
		if item.Workflow == "generic-sql-get" &&
			item.Outcome != "inconclusive" {
			t.Fatalf(
				"redirect must be inconclusive: %+v",
				item,
			)
		}
	}
}
