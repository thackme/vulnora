package dvwasql

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDVWASQLComparisonFixtures(t *testing.T) {
	for _, tt := range []struct {
		name, security string
		want           []int
		outcome        string
	}{
		{"low_semantic", "low", []int{1, 1, 0, 0}, "observed"},
		{"high_negative_control", "high", []int{1, 0, 0, 0}, "not_demonstrated"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			calls := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				if r.Header.Get("Cookie") != "PHPSESSID=fixture; security="+tt.security {
					http.Error(w, "cookie invalid", 403)
					return
				}
				w.Header().Set("Content-Type", "text/html")
				switch r.URL.Path {
				case "/dvwa/security.php":
					fmt.Fprintf(w, `<a href="logout.php">Logout</a><b>Security Level:</b> %s`, tt.security)
				case "/dvwa/vulnerabilities/sqli/":
					if r.URL.RawQuery == "" {
						fmt.Fprint(w, `<form action="#" method="GET"><input type="text" name="id"><input type="submit" name="Submit" value="Submit"></form>`)
						return
					}
					id := r.URL.Query().Get("id")
					show := id == "1" || (tt.security == "low" && id == "1' AND '1'='1")
					if show {
						fmt.Fprint(w, `<pre>ID: 1<br />First name: admin<br />Surname: Smith</pre>`)
					} else {
						fmt.Fprint(w, `<p>No results</p>`)
					}
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			// httptest defaults to loopback, which is the explicitly permitted lab scope.
			url := srv.URL + "/dvwa/"
			t.Setenv("TEST_DVWA_COOKIE", "PHPSESSID=fixture; security="+tt.security)
			res, err := Run(context.Background(), Options{Target: url, CookieEnv: "TEST_DVWA_COOKIE", Security: tt.security, Authorized: true, Active: true})
			if err != nil {
				t.Fatal(err)
			}
			if res.Assessment != tt.outcome {
				t.Fatalf("assessment=%s reason=%s", res.Assessment, res.Reason)
			}
			if !res.SecurityVerifiedBefore || !res.SecurityVerifiedAfter || res.Authentication != "authenticated_verified" {
				t.Fatalf("preflight/postflight failed: %+v", res)
			}
			if res.Requests != 7 || calls != 7 {
				t.Fatalf("requests=%d calls=%d", res.Requests, calls)
			}
			for i, count := range tt.want {
				if res.Semantic.RecordCounts[i] != count {
					t.Fatalf("counts=%v want=%v", res.Semantic.RecordCounts, tt.want)
				}
			}
			if len(res.Findings) != 0 {
				t.Fatal("must not claim confirmed SQLi")
			}
		})
	}
}
func TestRefusesMissingAuthorization(t *testing.T) {
	_, e := Run(context.Background(), Options{Target: "http://127.0.0.1/dvwa/", Security: "low"})
	if e == nil || !strings.Contains(e.Error(), "authorize-lab") {
		t.Fatal(e)
	}
}
func TestPrivateScope(t *testing.T) {
	for _, target := range []string{"http://example.com/dvwa/", "https://127.0.0.1/dvwa/", "http://127.0.0.1/not-dvwa/", "http://192.168.189.128:3000/dvwa/"} {
		if _, e := approvedRoot(target); e == nil {
			t.Fatalf("accepted %q", target)
		}
	}
}
func TestCookieSafety(t *testing.T) {
	for _, cookie := range []string{"foo", "PHPSESSID=abc", "PHPSESSID=abc; security=high\r\nX:1", "PHPSESSID=abc; PHPSESSID=def; security=low"} {
		if safeCookie(cookie) == nil {
			t.Fatalf("accepted %q", cookie)
		}
	}
}
func TestVerifyAfterControlsFailsClosed(t *testing.T) {
	securityCalls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if strings.HasSuffix(r.URL.Path, "security.php") {
			securityCalls++
			if securityCalls == 2 {
				fmt.Fprint(w, `<a href="logout.php">Logout</a><b>Security Level:</b> low`)
			} else {
				fmt.Fprint(w, `<a href="logout.php">Logout</a><b>Security Level:</b> high`)
			}
			return
		}
		if r.URL.RawQuery == "" {
			fmt.Fprint(w, `<form method="GET"><input name="id"></form>`)
			return
		}
		fmt.Fprint(w, `<pre>ID: 1<br />First name: admin<br /></pre>`)
	}))
	defer srv.Close()
	t.Setenv("TEST_DVWA_COOKIE", "PHPSESSID=fixture; security=high")
	r, e := Run(context.Background(), Options{Target: srv.URL + "/dvwa/", CookieEnv: "TEST_DVWA_COOKIE", Security: "high", Authorized: true, Active: true})
	if e != nil {
		t.Fatal(e)
	}
	if r.Assessment != "inconclusive" || r.SecurityVerifiedAfter || len(r.Findings) != 0 {
		t.Fatalf("unexpected result: %+v", r)
	}
}
