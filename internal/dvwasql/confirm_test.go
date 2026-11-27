package dvwasql

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func confirmationFixture(t *testing.T, security string, inconsistent bool, changeSecurity bool, showForm bool) (string, *int, func()) {
	t.Helper()
	hits := 0
	securityHits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if !strings.Contains(r.Header.Get("Cookie"), "PHPSESSID=fixture") {
			http.Error(w, "bad cookie", 403)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/dvwa/security.php":
			securityHits++
			displayed := security
			if changeSecurity && securityHits > 1 {
				displayed = "high"
			}
			fmt.Fprintf(w, `<a href="logout.php">Logout</a><b>Security Level:</b> %s`, displayed)
		case "/dvwa/vulnerabilities/sqli/":
			if r.URL.RawQuery == "" {
				if showForm {
					fmt.Fprint(w, `<form action="#" method="GET"><input type="text" name="id"><input type="submit" name="Submit" value="Submit"></form>`)
				}
				return
			}
			id := r.URL.Query().Get("id")
			show := id == "1"
			if security == "low" && (id == "1' AND '1'='1" || id == "1' AND '2'='2") {
				show = true
			}
			if inconsistent && id == "1' AND '2'='2" {
				show = false
			}
			if show {
				fmt.Fprint(w, `<pre>ID: 1<br />First name: admin<br />Surname: Smith</pre>`)
			} else {
				fmt.Fprint(w, `<p>No results</p>`)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	return srv.URL + "/dvwa/", &hits, srv.Close
}
func TestConfirmationPositiveAndNegative(t *testing.T) {
	for _, tc := range []struct {
		security, expected, exploit string
		findings                    int
	}{
		{"low", "confirmed_lab_boolean_sqli", "bounded_boolean_query_influence_demonstrated", 1},
		{"high", "not_demonstrated", "not_demonstrated", 0},
	} {
		t.Run(tc.security, func(t *testing.T) {
			root, hits, closeFn := confirmationFixture(t, tc.security, false, false, true)
			defer closeFn()
			t.Setenv("TEST_SESSION_COOKIE", "PHPSESSID=fixture; security="+tc.security)
			r, e := RunConfirmation(context.Background(), Options{Target: root, Security: tc.security, CookieEnv: "TEST_SESSION_COOKIE", Authorized: true, Active: true})
			if e != nil {
				t.Fatal(e)
			}
			if r.Status != "completed" || r.Assessment != tc.expected || r.ExploitabilityAssessment != tc.exploit || len(r.Findings) != tc.findings {
				t.Fatalf("unexpected result: %+v", r)
			}
			if r.Requests != 11 || *hits != 11 || len(r.Rounds) != 2 || !r.SecurityVerifiedBefore || !r.SecurityVerifiedAfter {
				t.Fatalf("request/evidence failure: %+v; hits=%d", r, *hits)
			}
			for _, round := range r.Rounds {
				if len(round.HTTPStatuses) != 4 || len(round.BodySHA256) != 4 || len(round.Semantic.RecordCounts) != 4 {
					t.Fatalf("incomplete round: %+v", round)
				}
			}
			if tc.security == "low" && (!r.Rounds[0].Verified || !r.Rounds[1].Verified) {
				t.Fatal("positive control mismatch")
			}
			if tc.security == "high" && (r.Rounds[0].Verified || r.Rounds[1].Verified) {
				t.Fatal("negative control falsely verified")
			}
		})
	}
}
func TestConfirmationInconsistentControlDoesNotConfirm(t *testing.T) {
	root, _, closeFn := confirmationFixture(t, "low", true, false, true)
	defer closeFn()
	t.Setenv("TEST_SESSION_COOKIE", "PHPSESSID=fixture; security=low")
	r, e := RunConfirmation(context.Background(), Options{Target: root, Security: "low", CookieEnv: "TEST_SESSION_COOKIE", Authorized: true, Active: true})
	if e != nil {
		t.Fatal(e)
	}
	if r.Assessment != "not_demonstrated" || len(r.Findings) != 0 || r.Rounds[1].Verified {
		t.Fatalf("should not confirm: %+v", r)
	}
}
func TestConfirmationSecurityShiftFailsClosed(t *testing.T) {
	root, _, closeFn := confirmationFixture(t, "low", false, true, true)
	defer closeFn()
	t.Setenv("TEST_SESSION_COOKIE", "PHPSESSID=fixture; security=low")
	r, e := RunConfirmation(context.Background(), Options{Target: root, Security: "low", CookieEnv: "TEST_SESSION_COOKIE", Authorized: true, Active: true})
	if e != nil {
		t.Fatal(e)
	}
	if r.Status == "completed" || r.SecurityVerifiedAfter || r.Assessment != "inconclusive" || len(r.Findings) != 0 {
		t.Fatalf("security check should fail closed: %+v", r)
	}
}
func TestConfirmationMissingFormSendsNoControls(t *testing.T) {
	root, hits, closeFn := confirmationFixture(t, "low", false, false, false)
	defer closeFn()
	t.Setenv("TEST_SESSION_COOKIE", "PHPSESSID=fixture; security=low")
	r, e := RunConfirmation(context.Background(), Options{Target: root, Security: "low", CookieEnv: "TEST_SESSION_COOKIE", Authorized: true, Active: true})
	if e != nil {
		t.Fatal(e)
	}
	if *hits != 2 || r.Requests != 2 || len(r.Findings) != 0 || r.Assessment != "not_assessed" {
		t.Fatalf("missing form should block controls: %+v", r)
	}
}
func TestConfirmationCookieLevelMismatchNoNetwork(t *testing.T) {
	t.Setenv("TEST_SESSION_COOKIE", "PHPSESSID=fixture; security=low")
	_, e := RunConfirmation(context.Background(), Options{Target: "http://127.0.0.1/dvwa/", Security: "high", CookieEnv: "TEST_SESSION_COOKIE", Authorized: true, Active: true})
	if e == nil || !strings.Contains(e.Error(), "does not match") {
		t.Fatal(e)
	}
}
