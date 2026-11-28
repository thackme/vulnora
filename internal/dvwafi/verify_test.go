package dvwafi

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func testDVWAFI(t *testing.T, security string, negativeHasCSS bool, postMismatch bool) (Result, int) {
	t.Helper()
	requests := 0
	const css = "div#container {\ndiv.vulnerable_code_area {"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.Method != "GET" || r.URL.Path != "/dvwa/security.php" && r.URL.Path != "/dvwa/vulnerabilities/fi/" {
			t.Errorf("unsafe request: %s %s", r.Method, r.URL.String())
			http.Error(w, "not found", 404)
			return
		}
		if r.Header.Get("Cookie") != "PHPSESSID=fixture; security="+security {
			t.Errorf("cookie omitted")
			w.WriteHeader(403)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=UTF-8")
		if r.URL.Path == "/dvwa/security.php" {
			level := security
			if postMismatch && requests == 7 {
				level = "high"
			}
			fmt.Fprintf(w, `<a href="/dvwa/logout.php">Logout</a> Security Level: <em>%s</em>`, level)
			return
		}
		q := r.URL.Query()
		if len(q) != 1 || len(q["page"]) != 1 {
			t.Errorf("unexpected query %v", q)
		}
		switch q.Get("page") {
		case "include.php":
			fmt.Fprint(w, `<h1>Vulnerability: File Inclusion</h1><a href="?page=file1.php">file1.php</a><a href="?page=file2.php">file2.php</a>`)
		case "file1.php":
			fmt.Fprint(w, `<h3>File 1</h3>`)
		case "file2.php":
			fmt.Fprint(w, `<h3>File 2</h3>`)
		case traversal:
			if security == "low" {
				fmt.Fprint(w, css)
			} else {
				fmt.Fprint(w, `ERROR: File not found!`)
			}
		case missing:
			if negativeHasCSS {
				fmt.Fprint(w, css)
			} else {
				fmt.Fprint(w, `Warning: include(): failed to open stream`)
			}
		default:
			t.Errorf("unapproved FI candidate: %v", q)
		}
	}))
	defer srv.Close()
	cookieEnv := "VULNORA_DVWA_FI_TEST_COOKIE"
	t.Setenv(cookieEnv, "PHPSESSID=fixture; security="+security)
	u, _ := url.Parse(srv.URL)
	got, err := Run(context.Background(), Options{Target: u.String() + "/dvwa/", CookieEnv: cookieEnv, Security: security, Active: true, Authorized: true, Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return got, requests
}

func TestLowConfirmedWithSevenBoundedRequests(t *testing.T) {
	r, n := testDVWAFI(t, "low", false, false)
	if n != MaxRequests || r.Requests != MaxRequests || !r.Confirmed || r.Status != "completed" || r.R1Outcome != "controlled_file_inclusion_verified" || r.R7Outcome != "controlled_path_traversal_verified" || !r.SecurityVerifiedBefore || !r.SecurityVerifiedAfter {
		t.Fatalf("unexpected result: %+v; requests=%d", r, n)
	}
}
func TestHighExpectedFileSelectionDoesNotProveTraversal(t *testing.T) {
	r, n := testDVWAFI(t, "high", false, false)
	if n != MaxRequests || r.Confirmed || r.R1Outcome != "file_selection_observed" || r.R7Outcome != "not_demonstrated" {
		t.Fatalf("false positive: %+v", r)
	}
}
func TestNegativeControlPreventsFalsePositive(t *testing.T) {
	r, _ := testDVWAFI(t, "low", true, false)
	if r.Confirmed || r.R7Outcome != "not_demonstrated" {
		t.Fatalf("negative control failed: %+v", r)
	}
}
func TestPostflightMismatchBlocksConfirmation(t *testing.T) {
	r, _ := testDVWAFI(t, "low", false, true)
	if r.Confirmed || r.Status != "inconclusive" || r.SecurityVerifiedAfter {
		t.Fatalf("security mismatch promoted: %+v", r)
	}
}
func TestInvalidPreconditionsCannotSendRequests(t *testing.T) {
	t.Setenv("VULNORA_DVWA_FI_TEST_COOKIE", "PHPSESSID=fixture; security=low")
	cases := []Options{
		{Target: "http://8.8.8.8/dvwa/", CookieEnv: "VULNORA_DVWA_FI_TEST_COOKIE", Security: "low", Active: true, Authorized: true, Timeout: 2 * time.Second},
		{Target: "http://127.0.0.1/dvwa/", CookieEnv: "VULNORA_DVWA_FI_TEST_COOKIE", Security: "low", Active: true, Authorized: false, Timeout: 2 * time.Second},
		{Target: "http://127.0.0.1/dvwa/", CookieEnv: "VULNORA_DVWA_FI_TEST_COOKIE", Security: "high", Active: true, Authorized: true, Timeout: 2 * time.Second},
		{Target: "http://127.0.0.1/dvwa/", CookieEnv: "VULNORA_DVWA_FI_TEST_COOKIE", Security: "low", Active: true, Authorized: true, Timeout: 16 * time.Second},
		{Target: "http://127.0.0.1/dvwa/?page=../../etc/passwd", CookieEnv: "VULNORA_DVWA_FI_TEST_COOKIE", Security: "low", Active: true, Authorized: true, Timeout: 2 * time.Second},
	}
	for _, opts := range cases {
		r, err := Run(context.Background(), opts)
		if err == nil || r.Requests != 0 {
			t.Fatalf("ineligible options accepted: %+v, %+v", opts, r)
		}
	}
}
func TestSafeMarkersRequireIndependentControlEvidence(t *testing.T) {
	var bodies [5]string
	bodies[1] = "<h3>File 1</h3>"
	bodies[2] = "<h3>File 2</h3>"
	bodies[3] = "div#container {\ndiv.vulnerable_code_area {"
	selection, traversed := classify("low", bodies)
	if !selection || !traversed {
		t.Fatal("real evidence rejected")
	}
	bodies[0] = strings.Join([]string{"div#container {", "div.vulnerable_code_area {"}, "\n")
	_, traversed = classify("low", bodies)
	if traversed {
		t.Fatal("baseline CSS marker must invalidate traversal proof")
	}
}
