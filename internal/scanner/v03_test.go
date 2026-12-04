package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestV03ScopeAndSession(t *testing.T) {
	requests := []string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.URL.Path)
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/dvwa/" {
			if r.Header.Get("Cookie") != "PHPSESSID=localtest" {
				http.Redirect(w, r, "/dvwa/login.php", http.StatusFound)
				return
			}
			w.Write([]byte(`<a href="/dvwa/vulnerabilities/sqli/">SQLi</a><a href="/other/">Out</a><form action="/dvwa/post.php"><input name="q"></form>`))
			return
		}
		if r.URL.Path == "/dvwa/login.php" {
			w.Write([]byte(`<input type="password" name="password">`))
			return
		}
		w.Write([]byte("ok"))
	}))
	defer srv.Close()
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "rule.json"), []byte(`{"id":"root","name":"Root","path":"/phpinfo.php","contains":"PHP Version"}`), 0600)
	rep, err := Run(context.Background(), Config{Target: srv.URL + "/dvwa/", RulesDir: dir, Scope: "path", Cookie: "PHPSESSID=localtest", MaxPages: 5})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range requests {
		if !strings.HasPrefix(p, "/dvwa/") {
			t.Fatalf("out of path request: %s", p)
		}
	}
	if rep.Stats.PagesCrawled != 3 || len(rep.Forms) != 1 || rep.Stats.RuleRequests != 0 || !contains(rep.Checked, srv.URL+"/dvwa/post.php") {
		t.Fatalf("unexpected report: %+v", rep)
	}
	if rep.AuthStatus != "cookie-supplied-unverified" {
		t.Fatal(rep.AuthStatus)
	}
	if strings.Contains(strings.Join(rep.Errors, " "), "PHPSESSID") {
		t.Fatal("cookie leaked")
	}
}
func TestV03LoginObservedWithoutCookie(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/dvwa/" {
			http.Redirect(w, r, "/dvwa/login.php", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<form><input type="password" name="p"></form>`))
	}))
	defer srv.Close()
	rep, err := Run(context.Background(), Config{Target: srv.URL + "/dvwa/", RulesDir: t.TempDir(), Scope: "path", MaxPages: 2})
	if err != nil {
		t.Fatal(err)
	}
	if rep.AuthStatus != "login-page-observed" || rep.Stats.AuthRedirects < 1 {
		t.Fatalf("auth state: %+v", rep)
	}
}
func TestV03InvalidScopeAndCookie(t *testing.T) {
	_, err := Run(context.Background(), Config{Target: "http://example.test", RulesDir: t.TempDir(), Scope: "nonsense"})
	if err == nil {
		t.Fatal("invalid scope accepted")
	}
	_, err = Run(context.Background(), Config{Target: "http://example.test", RulesDir: t.TempDir(), Cookie: "x\ny"})
	if err == nil {
		t.Fatal("newline cookie accepted")
	}
}
