package dvwasql

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestBlindIndependentControlsConfirmAndBudget(t *testing.T) {
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		n++
		w.Header().Set("Content-Type", "text/html")
		switch req.URL.Path {
		case "/dvwa/security.php":
			fmt.Fprint(w, `<a href="logout.php">logout</a><em>Security Level:</em> low`)
		case "/dvwa/vulnerabilities/sqli_blind/":
			id := req.URL.Query().Get("id")
			if req.URL.Query().Get("Submit") == "" {
				fmt.Fprint(w, `SQL Injection (Blind)<form method="GET"><input name="id"/></form>`)
				return
			}
			if id == "1" || id == "1' AND '1'='1" || id == "1' AND '2'='2" {
				fmt.Fprint(w, "<pre>User ID exists in the database.</pre>")
				return
			}
			w.WriteHeader(404)
			fmt.Fprint(w, "<pre>User ID is MISSING from the database.</pre>")
		default:
			t.Errorf("unexpected path: %s", req.URL.Path)
		}
	}))
	defer srv.Close()
	t.Setenv("BLIND_FIXTURE_COOKIE", "PHPSESSID=fixture; security=low")
	r, e := RunBlindConfirmation(context.Background(), Options{Target: srv.URL + "/dvwa/", CookieEnv: "BLIND_FIXTURE_COOKIE", Security: "low", Authorized: true, Active: true, Timeout: 2 * time.Second})
	if e != nil || r.Assessment != "confirmed_lab_blind_boolean_sqli" || len(r.Findings) != 1 || r.Requests != 11 || n != 11 || len(r.Rounds) != 2 || !r.Rounds[0].Verified || !r.Rounds[1].Verified {
		t.Fatalf("invalid bounded blind SQL positive: %+v %v, requests=%d", r, e, n)
	}
	if strings.Contains(fmt.Sprintf("%+v", r), "' AND '") {
		t.Fatal("raw injected control leaked into report")
	}
}
func TestBlindReflectionOnlyCannotConfirm(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if req.URL.Path == "/dvwa/security.php" {
			fmt.Fprint(w, `<a href="logout.php">logout</a><em>Security Level:</em> low`)
			return
		}
		if req.URL.Query().Get("Submit") == "" {
			fmt.Fprint(w, `SQL Injection (Blind)<form method="GET"><input name="id"></form>`)
			return
		}
		fmt.Fprintf(w, "<pre>User ID exists in the database.</pre>Echo %s", req.URL.Query().Get("id"))
	}))
	defer srv.Close()
	t.Setenv("BLIND_FIXTURE_COOKIE", "PHPSESSID=fixture; security=low")
	r, e := RunBlindConfirmation(context.Background(), Options{Target: srv.URL + "/dvwa/", CookieEnv: "BLIND_FIXTURE_COOKIE", Security: "low", Authorized: true, Active: true, Timeout: 2 * time.Second})
	if e != nil || r.Assessment != "not_demonstrated" || len(r.Findings) != 0 {
		t.Fatalf("false positive blind check: %+v %v", r, e)
	}
}
func TestBlindRejectsUnsafeScopeBeforeNetwork(t *testing.T) {
	r, e := RunBlindConfirmation(context.Background(), Options{Target: "https://example.org/dvwa/", Security: "low", Active: true, Authorized: true})
	if e == nil || r.Requests != 0 {
		t.Fatalf("unsafe target admitted: %+v %v", r, e)
	}
}
