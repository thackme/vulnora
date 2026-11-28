package mutr5

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func newR5Fixture(t *testing.T, allow bool) (*httptest.Server, *int) {
	t.Helper()
	n := new(int)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		*n++
		w.Header().Set("Content-Type", "text/html")
		if req.URL.Path != "/mutillidae/index.php" || req.URL.Query().Get("page") != "dns-lookup.php" {
			t.Errorf("unexpected route: %s", req.URL.String())
			w.WriteHeader(404)
			return
		}
		if req.Header.Get("Cookie") != "PHPSESSID=fake" {
			t.Errorf("missing controlled cookie")
		}
		form := `<h1>DNS Lookup</h1><div>Security Level: 0</div><form action="index.php?page=dns-lookup.php" method="post"><input name="target_host"></form>`
		if req.Method != "POST" {
			fmt.Fprint(w, form)
			return
		}
		_ = req.ParseForm()
		input := req.FormValue("target_host")
		out := "DNS lookup output"
		if allow && strings.Contains(input, MarkerA) {
			out += "\n" + MarkerA + "\n"
		}
		if allow && strings.Contains(input, MarkerB) {
			out += "\n" + MarkerB + "\n"
		}
		// Reflection is deliberately outside the shell-output element.
		fmt.Fprintf(w, "%s<div>Results for %s</div><pre class=\"output\">%s</pre>", form, input, out)
	}))
	return s, n
}
func TestMutillidaeR5FixedOutputConfirmation(t *testing.T) {
	srv, n := newR5Fixture(t, true)
	defer srv.Close()
	r, e := Run(context.Background(), Options{Target: srv.URL + "/mutillidae/", Authorized: true, Active: true, Timeout: 2 * time.Second, Login: func(context.Context, string, time.Duration) (string, string, int, error) {
		return "PHPSESSID=fake", "0", 4, nil
	}})
	if e != nil || !r.Confirmed || r.Assessment != "fixed_command_output_verified" || r.Requests != 10 || r.PostRequests != 4 || *n != 6 {
		t.Fatalf("unexpected R5 result: %+v err=%v actualReq=%d", r, e, *n)
	}
}
func TestMutillidaeR5ReflectionCannotConfirm(t *testing.T) {
	srv, n := newR5Fixture(t, false)
	defer srv.Close()
	r, e := Run(context.Background(), Options{Target: srv.URL + "/mutillidae/", Authorized: true, Active: true, Timeout: 2 * time.Second, Login: func(context.Context, string, time.Duration) (string, string, int, error) {
		return "PHPSESSID=fake", "0", 4, nil
	}})
	if e != nil || r.Confirmed || r.Assessment != "not_demonstrated" || *n != 6 {
		t.Fatalf("reflection false positive: %+v %v", r, e)
	}
}
// The Mutillidae lab may need up to 45 seconds for one HTTP request.
// This must not relax the request count or fail-closed 46-second bound.
func TestMutillidaeR5FortyFiveSecondTimeout(t *testing.T) {
	srv, count := newR5Fixture(t, true)
	defer srv.Close()
	good := Options{Target: srv.URL + "/mutillidae/", Authorized: true, Active: true, Timeout: 45 * time.Second, Login: func(context.Context, string, time.Duration) (string, string, int, error) {
		return "PHPSESSID=fake", "0", 4, nil
	}}
	r, err := Run(context.Background(), good)
	if err != nil || !r.Confirmed || r.Requests != MaxRequests || *count != 6 {
		t.Fatalf("45s timeout was not accepted with unchanged request budget: %+v err=%v requests=%d", r, err, *count)
	}
	good.Timeout = 46 * time.Second
	r, err = Run(context.Background(), good)
	if err == nil || r.Requests != 0 || *count != 6 {
		t.Fatalf("46s timeout should fail before HTTP requests: %+v err=%v requests=%d", r, err, *count)
	}
}

func TestMutillidaeR5SecureLevelSkipAndUnsafeTarget(t *testing.T) {
	srv, n := newR5Fixture(t, true)
	defer srv.Close()
	r, e := Run(context.Background(), Options{Target: srv.URL + "/mutillidae/", Authorized: true, Active: true, Timeout: 2 * time.Second, Login: func(context.Context, string, time.Duration) (string, string, int, error) {
		return "PHPSESSID=fake", "5", 4, nil
	}})
	if e != nil || r.Confirmed || r.Requests != 4 || *n != 0 {
		t.Fatalf("secure level should skip: %+v %v", r, e)
	}
	r, e = Run(context.Background(), Options{Target: "http://example.com/mutillidae/", Authorized: true, Active: true})
	if e == nil || r.Requests != 0 {
		t.Fatalf("unsafe target accepted: %+v %v", r, e)
	}
}
