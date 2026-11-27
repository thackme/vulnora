package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestV068VerifiedExternalSessionAndStaticExclusion(t *testing.T) {
	hits := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits[r.URL.Path]++
		w.Header().Set("Content-Type", "text/html")
		authenticated := false
		if c, e := r.Cookie("sessionid"); e == nil && c.Value == "valid" {
			authenticated = true
		}
		switch r.URL.Path {
		case "/app/":
			if !authenticated {
				http.Redirect(w, r, "/app/login.php", 302)
				return
			}
			w.Write([]byte(`<html><a href="assets/main.css">css</a><a href="logo.png">logo</a><a href="inside.php">inside</a></html>`))
		case "/app/verify.php":
			if !authenticated {
				http.Redirect(w, r, "/app/login.php", 302)
				return
			}
			w.Write([]byte(`<html>ACCOUNT_VIEW_ALLOWED</html>`))
		case "/app/inside.php":
			w.Write([]byte("<html>inner content</html>"))
		case "/app/login.php":
			w.Write([]byte(`<html><input type="password" name="password"></html>`))
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	t.Setenv("VULNORA_TEST_COOKIE", "sessionid=valid; security=low")
	cfg := Config{Target: srv.URL + "/app/", Scope: "path", RulesDir: t.TempDir(), WorkflowsDir: t.TempDir(), MaxPages: 4, SessionCookieEnv: "VULNORA_TEST_COOKIE", SessionVerifyURL: srv.URL + "/app/verify.php", SessionVerifyMarker: "ACCOUNT_VIEW_ALLOWED"}
	rep, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if rep.AuthStatus != "authenticated_verified_with_cookie" || rep.Status != "completed" || len(rep.Checked) != 2 || rep.Stats.Errors != 0 {
		t.Fatalf("unexpected status %+v", rep)
	}
	if hits["/app/assets/main.css"] != 0 || hits["/app/logo.png"] != 0 {
		t.Fatalf("static fetched: %+v", hits)
	}
	for _, ep := range rep.Endpoints {
		if strings.HasSuffix(ep.URL, ".css") || strings.HasSuffix(ep.URL, ".png") {
			t.Fatal("static endpoint recorded", ep)
		}
	}
	if strings.Contains(rep.Target, "valid") {
		t.Fatal("cookie leaked")
	}
}

func TestV068RejectsInvalidAndUnverifiedSessions(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte("<html>PUBLIC_MARKER</html>"))
	}))
	defer srv.Close()
	base := Config{Target: srv.URL + "/", RulesDir: t.TempDir(), WorkflowsDir: t.TempDir(), SessionCookieEnv: "VULNORA_TEST_COOKIE", SessionVerifyURL: srv.URL + "/protected", SessionVerifyMarker: "PUBLIC_MARKER"}
	t.Setenv("VULNORA_TEST_COOKIE", "sid=legitimate")
	rep, err := Run(context.Background(), base)
	if err != nil || rep.AuthStatus != "session-verification-failed" || rep.Stats.PagesCrawled != 0 || rep.Status != "partial" {
		t.Fatalf("expected fail closed: %+v %v", rep, err)
	}
	t.Setenv("VULNORA_TEST_COOKIE", "not-a-named-cookie")
	_, err = Run(context.Background(), base)
	if err == nil {
		t.Fatal("unnamed cookie accepted")
	}
	t.Setenv("VULNORA_TEST_COOKIE", "sid=abc")
	base.SessionVerifyURL = "http://example.org/protected"
	_, err = Run(context.Background(), base)
	if err == nil {
		t.Fatal("external verification URL accepted")
	}
	os.Unsetenv("VULNORA_TEST_COOKIE")
	base.SessionVerifyURL = srv.URL + "/protected"
	_, err = Run(context.Background(), base)
	if err == nil {
		t.Fatal("missing env accepted")
	}
}
