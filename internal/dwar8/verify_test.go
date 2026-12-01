package dwar8

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func securityPage(level, username string) string {
	return fmt.Sprintf(`<a href="/dvwa/logout.php">Logout</a><em>Username:</em> %s<br/><em>Security Level:</em> %s`, username, level)
}

func TestWeakIDConsecutiveAndSafe(t *testing.T) {
	count := uint64(31)
	postCount := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if !strings.Contains(r.Header.Get("Cookie"), "PHPSESSID=test") {
			t.Errorf("missing test session")
		}
		switch r.URL.Path {
		case "/dvwa/security.php":
			fmt.Fprint(w, securityPage("low", "admin"))
		case "/dvwa/vulnerabilities/weak_id/":
			if r.Method == "POST" {
				count++
				postCount++
				http.SetCookie(w, &http.Cookie{Name: "dvwaSession", Value: fmt.Sprint(count)})
			}
			fmt.Fprint(w, `<h1>Vulnerability: Weak Session IDs</h1><form method="post"><input type="submit" value="Generate" /></form>`)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	t.Setenv("VULNORA_R8_TEST_COOKIE", "PHPSESSID=test; security=low")
	got, err := RunWeakID(context.Background(), Config{Target: srv.URL + "/dvwa/", CookieEnv: "VULNORA_R8_TEST_COOKIE", Authorized: true, Active: true, Timeout: 2 * time.Second})
	if err != nil || !got.Confirmed || got.Outcome != "predictable_demo_cookie_sequence_verified" || got.Requests != 6 || postCount != 3 {
		t.Fatalf("result=%+v error=%v posts=%d", got, err, postCount)
	}
	exported := fmt.Sprintf("%+v", got)
	if strings.Contains(exported, "dvwaSession=32") || strings.Contains(exported, "dvwaSession=33") || strings.Contains(exported, "dvwaSession=34") || strings.Contains(exported, "PHPSESSID=test") || strings.Contains(exported, "test;") {
		t.Fatalf("exported cookie data: %+v", got)
	}
}

func TestWeakIDDoesNotPromoteNonSequentialCookie(t *testing.T) {
	count := uint64(4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/dvwa/security.php" {
			fmt.Fprint(w, securityPage("low", "admin"))
			return
		}
		if r.Method == "POST" {
			count += 2
			http.SetCookie(w, &http.Cookie{Name: "dvwaSession", Value: fmt.Sprint(count)})
		}
		fmt.Fprint(w, `<h1>Vulnerability: Weak Session IDs</h1><form method="post"></form>`)
	}))
	defer srv.Close()
	t.Setenv("VULNORA_R8_TEST_COOKIE", "PHPSESSID=test; security=low")
	got, err := RunWeakID(context.Background(), Config{Target: srv.URL + "/dvwa/", CookieEnv: "VULNORA_R8_TEST_COOKIE", Authorized: true, Active: true, Timeout: 2 * time.Second})
	if err != nil || got.Confirmed || got.Outcome != "not_demonstrated" || got.Requests != 6 {
		t.Fatalf("result=%+v err=%v", got, err)
	}
}

func TestAuthorizationNonAdminDifferential(t *testing.T) {
	total := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		total++
		if r.Method != "GET" {
			t.Errorf("unexpected state change: %s", r.Method)
		}
		c := r.Header.Get("Cookie")
		if !strings.Contains(c, "PHPSESSID=owned-nonadmin") {
			t.Error("missing independent account")
		}
		level := "low"
		if strings.Contains(c, "security=high") {
			level = "high"
		}
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/dvwa/security.php":
			fmt.Fprint(w, securityPage(level, "gordonb"))
		case "/dvwa/vulnerabilities/authbypass/":
			fmt.Fprint(w, `<h1>This page should only be accessible by the admin user.</h1><table id='user_table'></table>`)
		case "/dvwa/vulnerabilities/authbypass/get_user_data.php":
			w.Header().Set("Content-Type", "text/html; charset=UTF-8")
			if level == "high" {
				fmt.Fprint(w, `{"result":"fail","error":"Access denied"}`)
			} else {
				fmt.Fprint(w, `[{"user_id":1,"first_name":"A","surname":"B"}]`)
			}
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
	}))
	defer srv.Close()
	t.Setenv("VULNORA_R8_NONADMIN_TEST_COOKIE", "PHPSESSID=owned-nonadmin; security=low")
	got, err := RunAuthorization(context.Background(), Config{Target: srv.URL + "/dvwa/", CookieEnv: "VULNORA_R8_NONADMIN_TEST_COOKIE", Authorized: true, Active: true, Timeout: 2 * time.Second})
	if err != nil || !got.Confirmed || got.Requests != 6 || total != 6 || got.Outcome != "nonadmin_admin_only_user_listing_verified" {
		t.Fatalf("result=%+v err=%v total=%d", got, err, total)
	}
	if strings.Contains(fmt.Sprintf("%+v", got), "gordonb") || strings.Contains(fmt.Sprintf("%+v", got), "owned-nonadmin") {
		t.Fatal("identity leaked")
	}
}

func TestAuthorizationAdminCannotProveCrossRole(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, securityPage("low", "admin"))
	}))
	defer srv.Close()
	t.Setenv("VULNORA_R8_NONADMIN_TEST_COOKIE", "PHPSESSID=admin; security=low")
	got, err := RunAuthorization(context.Background(), Config{Target: srv.URL + "/dvwa/", CookieEnv: "VULNORA_R8_NONADMIN_TEST_COOKIE", Authorized: true, Active: true, Timeout: 2 * time.Second})
	if err != nil || got.Confirmed || got.Requests != 1 || got.Outcome != "not_assessed" {
		t.Fatalf("result=%+v err=%v", got, err)
	}
}

func TestDVWAR8PreflightFailClosed(t *testing.T) {
	t.Setenv("VULNORA_R8_TEST_COOKIE", "PHPSESSID=test; security=low")
	for _, target := range []string{"https://127.0.0.1/dvwa/", "http://example.com/dvwa/", "http://127.0.0.1/other/", "http://192.168.28.130:4000/dvwa/"} {
		_, err := RunWeakID(context.Background(), Config{Target: target, CookieEnv: "VULNORA_R8_TEST_COOKIE", Authorized: true, Active: true, Timeout: 2 * time.Second})
		if err == nil {
			t.Fatalf("unapproved root %q", target)
		}
	}
	_, err := RunWeakID(context.Background(), Config{Target: "http://127.0.0.1/dvwa/", CookieEnv: "VULNORA_R8_TEST_COOKIE", Authorized: false, Active: true, Timeout: 2 * time.Second})
	if err == nil {
		t.Fatal("missing authorization accepted")
	}
}
