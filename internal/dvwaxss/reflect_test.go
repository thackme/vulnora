package dvwaxss

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func fixture(t *testing.T, level string, strip bool, flip bool, missingForm bool) (string, *int, func()) {
	t.Helper()
	calls := 0
	securityCalls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if !strings.Contains(r.Header.Get("Cookie"), "PHPSESSID=fixture") {
			http.Error(w, "bad cookie", 403)
			return
		}
		switch r.URL.Path {
		case "/dvwa/security.php":
			securityCalls++
			v := level
			if flip && securityCalls > 1 {
				v = "high"
			}
			fmt.Fprintf(w, `<a href="logout.php">logout</a><b>Security Level:</b> %s`, v)
		case "/dvwa/vulnerabilities/xss_r/":
			if r.URL.RawQuery == "" {
				if !missingForm {
					fmt.Fprint(w, `<form action="#" method="GET"><input type="text" name="name"><input type="submit"></form>`)
				}
				return
			}
			value := r.URL.Query().Get("name")
			if level == "high" || strip {
				value = html.EscapeString(value)
			}
			fmt.Fprintf(w, "<pre>Hello %s</pre>", value)
		default:
			http.NotFound(w, r)
		}
	}))
	return srv.URL + "/dvwa/", &calls, srv.Close
}
func TestReflectedMarkupLowHigh(t *testing.T) {
	for _, tc := range []struct {
		level, assessment string
		findings          int
	}{{"low", "raw_html_reflection_observed", 1}, {"high", "not_demonstrated", 0}} {
		t.Run(tc.level, func(t *testing.T) {
			root, calls, close := fixture(t, tc.level, false, false, false)
			defer close()
			t.Setenv("VULNORA_TEST_XSS", "PHPSESSID=fixture; security="+tc.level)
			r, err := Run(context.Background(), Options{Target: root, Security: tc.level, CookieEnv: "VULNORA_TEST_XSS", Authorized: true, Active: true})
			if err != nil {
				t.Fatal(err)
			}
			if r.Assessment != tc.assessment || len(r.Findings) != tc.findings || r.Requests != 7 || *calls != 7 || !r.SecurityVerifiedBefore || !r.SecurityVerifiedAfter || len(r.Probes) != 4 {
				t.Fatalf("bad result: %+v (calls %d)", r, *calls)
			}
			if strings.Contains(fmt.Sprintf("%+v", r), "fixture") {
				t.Fatal("cookie leaked")
			}
		})
	}
}
func TestNoFalseFindingWhenEscaped(t *testing.T) {
	root, _, close := fixture(t, "low", true, false, false)
	defer close()
	t.Setenv("VULNORA_TEST_XSS", "PHPSESSID=fixture; security=low")
	r, e := Run(context.Background(), Options{Target: root, Security: "low", CookieEnv: "VULNORA_TEST_XSS", Authorized: true, Active: true})
	if e != nil || len(r.Findings) != 0 || r.Assessment != "not_demonstrated" {
		t.Fatalf("unexpected result: %+v, %v", r, e)
	}
}
func TestSecurityChangeFailsClosed(t *testing.T) {
	root, _, close := fixture(t, "low", false, true, false)
	defer close()
	t.Setenv("VULNORA_TEST_XSS", "PHPSESSID=fixture; security=low")
	r, e := Run(context.Background(), Options{Target: root, Security: "low", CookieEnv: "VULNORA_TEST_XSS", Authorized: true, Active: true})
	if e != nil || r.Status == "completed" || len(r.Findings) != 0 || r.SecurityVerifiedAfter {
		t.Fatalf("should fail closed: %+v %v", r, e)
	}
}
func TestMissingFormPreventsProbes(t *testing.T) {
	root, calls, close := fixture(t, "low", false, false, true)
	defer close()
	t.Setenv("VULNORA_TEST_XSS", "PHPSESSID=fixture; security=low")
	r, e := Run(context.Background(), Options{Target: root, Security: "low", CookieEnv: "VULNORA_TEST_XSS", Authorized: true, Active: true})
	if e != nil || *calls != 2 || r.Requests != 2 || len(r.Findings) != 0 {
		t.Fatalf("should stop: %+v %v", r, e)
	}
}
func TestSafetyGuards(t *testing.T) {
	t.Setenv("VULNORA_TEST_XSS", "PHPSESSID=fixture; security=low")
	cases := []Options{
		{Target: "http://example.com/dvwa/", Security: "low", CookieEnv: "VULNORA_TEST_XSS", Authorized: true, Active: true},
		{Target: "http://127.0.0.1/dvwa/", Security: "high", CookieEnv: "VULNORA_TEST_XSS", Authorized: true, Active: true},
		{Target: "http://127.0.0.1/dvwa/", Security: "low", CookieEnv: "VULNORA_TEST_XSS", Authorized: false, Active: true},
	}
	for _, tc := range cases {
		if _, e := Run(context.Background(), tc); e == nil {
			t.Fatalf("expected guard rejection: %+v", tc)
		}
	}
}
