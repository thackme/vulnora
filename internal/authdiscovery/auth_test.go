package authdiscovery

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAuthDiscoverSessionAndHTMLOnly(t *testing.T) {
	t.Setenv("VULNORA_USERNAME", "testuser")
	t.Setenv("VULNORA_PASSWORD", "testpass")
	mux := http.NewServeMux()
	mux.HandleFunc("/dvwa/login.php", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.Method == http.MethodPost {
			if r.FormValue("username") == "testuser" && r.FormValue("password") == "testpass" {
				http.SetCookie(w, &http.Cookie{Name: "session", Value: "secret", Path: "/"})
				http.Redirect(w, r, "/dvwa/index.php", http.StatusFound)
				return
			}
			w.Write([]byte(`<form method="post" action="login.php"><input name="username"><input name="password" type="password"></form>`))
			return
		}
		w.Write([]byte(`<form method="post" action="login.php"><input name="username"><input name="password" type="password"><input name="Login" type="submit" value="Login"></form>`))
	})
	mux.HandleFunc("/dvwa/index.php", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		cookie, e := r.Cookie("session")
		if e != nil || cookie.Value != "secret" {
			http.Redirect(w, r, "/dvwa/login.php", http.StatusFound)
			return
		}
		w.Write([]byte(`<html><a href="vulnerabilities/sqli/">SQL</a><a href="dvwa/css/login.css">CSS</a><a href="logout.php">Logout</a></html>`))
	})
	mux.HandleFunc("/dvwa/vulnerabilities/sqli/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<html><form method="GET" action="index.php"><input name="id"></form></html>`))
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	base := server.URL + "/dvwa/"
	r, e := Run(context.Background(), Options{Target: base, LoginURL: base + "login.php", VerifyURL: base + "index.php", UsernameEnv: "VULNORA_USERNAME", PasswordEnv: "VULNORA_PASSWORD", Authorized: true, MaxPages: 8})
	if e != nil {
		t.Fatal(e)
	}
	if !r.Authenticated || r.AuthStatus != "authenticated_verified" || len(r.Pages) != 2 || len(r.Forms) != 1 {
		t.Fatalf("unexpected result: %+v", r)
	}
	if strings.Contains(strings.Join(r.Pages, ","), "logout") || strings.Contains(strings.Join(r.Pages, ","), "css") {
		t.Fatalf("should skip non-page URLs: %+v", r.Pages)
	}
}
func TestAuthDiscoverRejectsMissingApprovalAndExternal(t *testing.T) {
	t.Setenv("VULNORA_USERNAME", "x")
	t.Setenv("VULNORA_PASSWORD", "x")
	opt := Options{Target: "http://127.0.0.1/dvwa/", LoginURL: "http://127.0.0.1/dvwa/login.php", VerifyURL: "http://127.0.0.1/dvwa/index.php", UsernameEnv: "VULNORA_USERNAME", PasswordEnv: "VULNORA_PASSWORD"}
	if _, e := Run(context.Background(), opt); e == nil {
		t.Fatal("no approval should fail")
	}
	opt.Authorized = true
	opt.Target = "http://example.com/dvwa/"
	if _, e := Run(context.Background(), opt); e == nil {
		t.Fatal("public target should fail")
	}
	opt.Target = "http://127.0.0.1/dvwa/"
	opt.VerifyURL = "http://127.0.0.1/admin/"
	if _, e := Run(context.Background(), opt); e == nil {
		t.Fatal("out-of-path verify should fail")
	}
}

func TestAuthDiscoverFailedLoginNotVerified(t *testing.T) {
	t.Setenv("VULNORA_USERNAME", "wrong")
	t.Setenv("VULNORA_PASSWORD", "wrong")
	mux := http.NewServeMux()
	loginHTML := `<html><form method="post" action="login.php"><input name="username"><input type="password" name="password"></form></html>`
	mux.HandleFunc("/dvwa/login.php", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(loginHTML))
	})
	mux.HandleFunc("/dvwa/index.php", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/dvwa/login.php", http.StatusFound)
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	base := server.URL + "/dvwa/"
	res, err := Run(context.Background(), Options{Target: base, LoginURL: base + "login.php", VerifyURL: base + "index.php", UsernameEnv: "VULNORA_USERNAME", PasswordEnv: "VULNORA_PASSWORD", Authorized: true})
	if err == nil || res.Authenticated || res.AuthStatus != "login_unverified" {
		t.Fatalf("failed login must not appear authenticated: %+v; err=%v", res, err)
	}
}
