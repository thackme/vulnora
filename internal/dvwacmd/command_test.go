package dvwacmd

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func fixture(t *testing.T, level string, execute, changeLevel, missingForm, reflectOnly bool) (string, *int, func()) {
	t.Helper()
	count := 0
	securityCalls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count++
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if !strings.Contains(r.Header.Get("Cookie"), "PHPSESSID=fixture") {
			http.Error(w, "unauthorized", 403)
			return
		}
		switch r.URL.Path {
		case "/dvwa/security.php":
			securityCalls++
			lv := level
			if changeLevel && securityCalls > 1 {
				lv = "high"
			}
			fmt.Fprintf(w, `<a href="logout.php">Logout</a><b>Security Level:</b> %s`, lv)
		case "/dvwa/vulnerabilities/exec/":
			if r.Method == "GET" {
				if !missingForm {
					fmt.Fprint(w, `<form action="#" method="POST"><input name="ip" type="text"><input name="submit" value="submit" type="submit"></form>`)
				}
				return
			}
			if r.Method != "POST" {
				http.Error(w, "wrong method", 405)
				return
			}
			if r.PostFormValue("submit") != "submit" {
				http.Error(w, "submit control absent", http.StatusBadRequest)
				return
			}
			ip := r.FormValue("ip")
			fmt.Fprint(w, "<pre>PING 127.0.0.1 (127.0.0.1) 56(84) bytes of data.\n64 bytes from 127.0.0.1: icmp_seq=1 ttl=64 time=0.02 ms\n")
			if reflectOnly {
				fmt.Fprint(w, html.EscapeString(ip))
			} else if execute {
				for _, marker := range []string{"VULNORA_CMD_A_", "VULNORA_CMD_B_"} {
					if i := strings.Index(ip, marker); i >= 0 {
						fmt.Fprintf(w, "%s\n", strings.Fields(ip[i:])[0])
					}
				}
			}
			fmt.Fprint(w, "</pre>")
		default:
			http.NotFound(w, r)
		}
	}))
	return srv.URL + "/dvwa/", &count, srv.Close
}
func TestLowPositiveHighNegative(t *testing.T) {
	for _, tc := range []struct {
		level    string
		execute  bool
		want     string
		findings int
	}{{"low", true, "confirmed_lab_post_command_interpretation", 1}, {"high", false, "not_demonstrated", 0}} {
		t.Run(tc.level, func(t *testing.T) {
			root, calls, close := fixture(t, tc.level, tc.execute, false, false, false)
			defer close()
			t.Setenv("VULNORA_TEST_COMMAND", "PHPSESSID=fixture; security="+tc.level)
			res, err := Run(context.Background(), Options{Target: root, Security: tc.level, CookieEnv: "VULNORA_TEST_COMMAND", Authorized: true, Active: true})
			if err != nil || res.Assessment != tc.want || len(res.Findings) != tc.findings || res.Requests != 7 || *calls != 7 || !res.SecurityVerifiedBefore || !res.SecurityVerifiedAfter {
				t.Fatalf("result %+v error %v calls %d", res, err, *calls)
			}
			if strings.Contains(fmt.Sprintf("%+v", res), "fixture") {
				t.Fatal("credential leakage")
			}
		})
	}
}
func TestEchoInputIsNotExecution(t *testing.T) {
	root, _, close := fixture(t, "low", false, false, false, true)
	defer close()
	t.Setenv("VULNORA_TEST_COMMAND", "PHPSESSID=fixture; security=low")
	res, err := Run(context.Background(), Options{Target: root, Security: "low", CookieEnv: "VULNORA_TEST_COMMAND", Authorized: true, Active: true})
	if err != nil || len(res.Findings) != 0 || res.Assessment != "not_demonstrated" {
		t.Fatalf("false positive: %+v %v", res, err)
	}
}
func TestSecurityFlipFailsClosed(t *testing.T) {
	root, _, close := fixture(t, "low", true, true, false, false)
	defer close()
	t.Setenv("VULNORA_TEST_COMMAND", "PHPSESSID=fixture; security=low")
	res, err := Run(context.Background(), Options{Target: root, Security: "low", CookieEnv: "VULNORA_TEST_COMMAND", Authorized: true, Active: true})
	if err != nil || res.Status == "completed" || len(res.Findings) != 0 {
		t.Fatalf("should block: %+v %v", res, err)
	}
}
func TestMissingFormStops(t *testing.T) {
	root, calls, close := fixture(t, "low", true, false, true, false)
	defer close()
	t.Setenv("VULNORA_TEST_COMMAND", "PHPSESSID=fixture; security=low")
	res, err := Run(context.Background(), Options{Target: root, Security: "low", CookieEnv: "VULNORA_TEST_COMMAND", Authorized: true, Active: true})
	if err != nil || res.Requests != 2 || *calls != 2 || len(res.Findings) != 0 {
		t.Fatalf("should stop: %+v %v", res, err)
	}
}
func TestSafety(t *testing.T) {
	t.Setenv("VULNORA_TEST_COMMAND", "PHPSESSID=fixture; security=low")
	for _, o := range []Options{{Target: "https://127.0.0.1/dvwa/", Security: "low", CookieEnv: "VULNORA_TEST_COMMAND", Authorized: true, Active: true}, {Target: "http://example.com/dvwa/", Security: "low", CookieEnv: "VULNORA_TEST_COMMAND", Authorized: true, Active: true}, {Target: "http://127.0.0.1/dvwa/", Security: "high", CookieEnv: "VULNORA_TEST_COMMAND", Authorized: true, Active: true}, {Target: "http://127.0.0.1/dvwa/", Security: "low", CookieEnv: "VULNORA_TEST_COMMAND", Authorized: true, Active: false}} {
		if _, err := Run(context.Background(), o); err == nil {
			t.Fatalf("expected guard: %+v", o)
		}
	}
}

func TestExactPOSTSubmitField(t *testing.T) {
	for _, tc := range []struct {
		html, name, value string
		ok                bool
	}{
		{`<form action="#" method="post"><input type="text" name="ip"><input type="submit" value="submit" name="submit"></form>`, "submit", "submit", true},
		{`<form action="#" method="post"><input type="text" name="ip"><input type="submit" value="Go" name="Send"></form>`, "Send", "Go", true},
		{`<form action="#" method="post"><input type="text" name="ip"><input type="submit" value="Go" name="Send"><input type="submit" value="B" name="Other"></form>`, "", "", false},
		{`<form action="https://other.example/run" method="post"><input type="text" name="ip"><input type="submit" name="submit" value="submit"></form>`, "", "", false},
		{`<form method="POST"><input type="text" name="ip"></form>`, "", "", false},
	} {
		name, value, err := commandFormFields(tc.html)
		if (err == nil) != tc.ok || name != tc.name || value != tc.value {
			t.Fatalf("form selection: name=%q value=%q err=%v html=%s", name, value, err, tc.html)
		}
	}
}

func TestMissingPingBaselineBlocksInjectionControls(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/dvwa/security.php":
			fmt.Fprint(w, `<a href="logout.php">Logout</a><b>Security Level:</b> low`)
		case "/dvwa/vulnerabilities/exec/":
			if r.Method == "GET" {
				fmt.Fprint(w, `<form method="post" action="#"><input name="ip" type="text"><input type="submit" name="submit" value="submit"></form>`)
			} else {
				if r.PostFormValue("submit") != "submit" {
					t.Error("wrong submit field")
				}
				if r.PostFormValue("ip") != "127.0.0.1" {
					t.Error("probe sent after invalid baseline")
				}
				fmt.Fprint(w, `<html><pre>Form accepted; ping disabled</pre></html>`)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	t.Setenv("VULNORA_TEST_COMMAND", "PHPSESSID=fixture; security=low")
	result, err := Run(context.Background(), Options{Target: srv.URL + "/dvwa/", Security: "low", CookieEnv: "VULNORA_TEST_COMMAND", Authorized: true, Active: true})
	if err != nil || calls != 3 || result.Requests != 3 || result.Assessment != "inconclusive" || len(result.Findings) != 0 || len(result.Probes) != 1 {
		t.Fatalf("baseline must halt probes: %+v err %v calls %d", result, err, calls)
	}
}
