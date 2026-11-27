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

func TestV09948R8AutomaticSessionCorrelation(t *testing.T) {
	const marker = "VULNORA_R8_AUTHORIZED_MARKER_2026"

	cases := []struct {
		name   string
		cookie string
		valid  bool
	}{
		{"valid_session", "PHPSESSID=authorized-lab", true},
		{"invalid_session", "PHPSESSID=invalid-lab", false},
		{"no_session", "", false},
		{"forged_role", "vulnora_role=analyst", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(
				func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == "/protected.php" {
						if r.Header.Get("Cookie") ==
							"PHPSESSID=authorized-lab" {
							fmt.Fprint(w, marker)
							return
						}

						http.Redirect(
							w, r, "/login.php",
							http.StatusFound,
						)
						return
					}

					w.Header().Set("Content-Type", "text/html")
					fmt.Fprint(w, `<html><body>
<form method="post" action="/login.php">
<input name="username">
<input name="password" type="password">
<button type="submit">Login</button>
</form></body></html>`)
				},
			))
			defer server.Close()

			report, err := Run(context.Background(), Config{
				Target:              server.URL + "/login.php",
				Scope:               "host",
				Cookie:              tc.cookie,
				SessionVerifyURL:    server.URL + "/protected.php",
				SessionVerifyMarker: marker,
				RulesDir:            t.TempDir(),
				WorkflowsDir: filepath.Join(
					"..", "..", "workflows",
				),
				DisableAutoProbes: true,
				MaxPages:          2,
				MaxRequests:       20,
			})

			// No cookie is an invalid verification configuration.
			// This must fail before the scanner proceeds.
			if tc.name == "no_session" {
				if err == nil ||
					!strings.Contains(
						err.Error(),
						"session verification requires a configured cookie",
					) {
					t.Fatalf(
						"expected missing-cookie rejection, got %v",
						err,
					)
				}
				return
			}

			if err != nil {
				t.Fatal(err)
			}

			verified := report.AuthStatus ==
				"authenticated_verified_with_cookie"

			if verified != tc.valid {
				t.Fatalf(
					"authentication state: got %q; valid=%v",
					report.AuthStatus, tc.valid,
				)
			}

			observed := false

			for _, item := range report.ParameterAssessments {
				if item.Workflow == "r8-session-access-evidence" &&
					item.Outcome == "applicability_observed" {
					observed = true
				}
			}

			if observed != tc.valid {
				t.Fatalf(
					"R8 verified-access evidence: got %v, want %v",
					observed, tc.valid,
				)
			}

			for _, finding := range report.Findings {
				if strings.HasPrefix(finding.RuleID, "r8-") {
					t.Fatalf(
						"unexpected R8 finding: %s",
						finding.RuleID,
					)
				}
			}

			if tc.valid {
				if report.Status != "completed" ||
					report.Stats.Errors != 0 {
					t.Fatalf(
						"valid session must complete: status=%q errors=%d",
						report.Status, report.Stats.Errors,
					)
				}
				return
			}

			// A supplied but invalid/forged cookie is NOT an
			// authenticated session. Verification fails closed.
			if report.AuthStatus != "session-verification-failed" {
				t.Fatalf(
					"rejected session status: %q",
					report.AuthStatus,
				)
			}

			if report.Status != "partial" {
				t.Fatalf(
					"rejected session report must be partial: %q",
					report.Status,
				)
			}

			if report.Stats.Errors != 1 {
				t.Fatalf(
					"expected one session verification error, got %d",
					report.Stats.Errors,
				)
			}

			if report.Stats.PagesCrawled != 0 {
				t.Fatalf(
					"rejected session unexpectedly crawled %d pages",
					report.Stats.PagesCrawled,
				)
			}

			if len(report.ParameterAssessments) != 0 ||
				len(report.Findings) != 0 {
				t.Fatal(
					"rejected session produced assessments or findings",
				)
			}

			if report.SessionVerification == nil {
				t.Fatal("missing session verification diagnostic")
			}

			t.Log(
				"invalid credentials correctly rejected before assessment",
			)
		})
	}
}
