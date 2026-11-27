package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTargetSafety(t *testing.T) {
	for _, s := range []string{"http://example.org", "https://192.168.28.130", "http://192.168.28.131", "http://192.168.28.130:80/other", "http://192.168.28.130@evil.com"} {
		if _, e := targetBase(s, "192.168.28.130"); e == nil {
			t.Errorf("accepted %s", s)
		}
	}
	if _, e := targetBase("http://192.168.28.130", "192.168.28.130"); e != nil {
		t.Fatal(e)
	}
	for _, p := range []string{"/admin", "//example.com/", "/dvwa/../secret", "/dvwa/%2e%2e/secret", "/mutillidae/../../"} {
		if _, e := safeRequestURL("http://127.0.0.1:10000", p); e == nil {
			t.Errorf("accepted path %s", p)
		}
	}
}
func TestToken(t *testing.T) {
	for _, s := range []string{`<input type='hidden' name='user_token' value='abc-123'>`, `<input value="abc-123" name="user_token" type="hidden">`} {
		if got := tokenFromHTML(s); got != "abc-123" {
			t.Fatalf("token: %q", got)
		}
	}
	if tokenFromHTML(`<input name="nothing" value="bad">`) != "" {
		t.Fatal("unexpected token")
	}
}
func TestSmokeAndAuth(t *testing.T) {
	auth := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/dvwa/login.php":
			if r.Method == "GET" {
				w.Write([]byte(`<form><input type="password" name="password"><input name='user_token' value='csrf'></form>`))
				return
			}
			r.ParseForm()
			if r.PostForm.Get("user_token") != "csrf" || r.PostForm.Get("username") != "test" {
				w.WriteHeader(403)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "PHPSESSID", Value: "signed", Path: "/"})
			auth = true
			w.Header().Set("Location", "index.php")
			w.WriteHeader(302)
		case "/dvwa/index.php":
			if !auth {
				w.Header().Set("Location", "login.php")
				w.WriteHeader(302)
				return
			}
			w.Write([]byte("DVWA protected"))
		case "/mutillidae/index.php":
			w.Write([]byte("Mutillidae " + r.URL.Query().Get("page")))
		default:
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	t.Setenv("VULNORA_DVWA_USER", "test")
	t.Setenv("VULNORA_DVWA_PASSWORD", "labpass")
	r := run(context.Background(), server.URL, true)
	if len(r.Applications) != 2 || r.Applications[0].Decision != "passed_scoped" || r.Applications[1].Decision != "passed_scoped" {
		t.Fatalf("unexpected report: %+v", r.Applications)
	}
	for _, a := range r.Applications {
		for _, c := range a.Checks {
			if strings.Contains(c.Detail, "labpass") {
				t.Fatal("secret in report")
			}
		}
	}
}
