package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestP391PathScopeStartURLWithoutTrailingSlash(t *testing.T) {
	for _, trailingSlash := range []bool{false, true} {
		label := "without-slash"
		suffix := "/dvwa"
		if trailingSlash {
			label = "with-slash"
			suffix = "/dvwa/"
		}
		t.Run(label, func(t *testing.T) {
			var requested []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requested = append(requested, r.URL.Path)
				switch r.URL.Path {
				case "/dvwa":
					http.Redirect(w, r, "/dvwa/", http.StatusFound)
				case "/dvwa/":
					http.Redirect(w, r, "login.php", http.StatusFound)
				case "/dvwa/login.php":
					w.Header().Set("Content-Type", "text/html")
					_, _ = w.Write([]byte(`<html><form action="/dvwa/login.php"><input type="password" name="password"></form><a href="/dvwa2/">Other app</a></html>`))
				default:
					t.Errorf("request escaped allowed scope: %s", r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			rep, err := Run(context.Background(), Config{Target: srv.URL + suffix, RulesDir: t.TempDir(), Scope: "path", MaxPages: 5})
			if err != nil {
				t.Fatal(err)
			}
			if rep.Status != "completed" || rep.Stats.PagesCrawled == 0 || len(rep.Checked) == 0 {
				t.Fatalf("start URL not crawled: status=%s pages=%d errors=%v", rep.Status, rep.Stats.PagesCrawled, rep.Errors)
			}
			if rep.AuthStatus != "login-page-observed" {
				t.Fatalf("unexpected auth state: %s", rep.AuthStatus)
			}
			for _, path := range requested {
				if path != "/dvwa" && !strings.HasPrefix(path, "/dvwa/") {
					t.Fatalf("out-of-scope request: %s", path)
				}
			}
		})
	}
}
