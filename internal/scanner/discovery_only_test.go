package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Discovery-only mode must crawl and record the attack surface (endpoints,
// technologies, cookies) while producing NO findings — no detection modules,
// no phpinfo check, no cookie-flag assessment.
func TestDiscoveryOnlyMapsSurfaceWithoutAssessment(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Powered-By", "PHP/8.2.12")
		// A session-like cookie missing HttpOnly/Secure/SameSite would normally
		// trigger a cookie-flag finding; discovery-only must not assess it.
		w.Header().Set("Set-Cookie", "PHPSESSID=abc123; Path=/")
		if r.URL.Path == "/phpinfo.php" {
			w.Write([]byte("<html>phpinfo() PHP Version 8.2.12</html>"))
			return
		}
		w.Write([]byte(`<html><a href="/phpinfo.php">info</a><a href="/page.php?id=1">p</a></html>`))
	}))
	defer srv.Close()

	report, err := Run(context.Background(), Config{Target: srv.URL + "/", DiscoveryOnly: true, MaxPages: 5})
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Findings) != 0 {
		t.Fatalf("discovery-only produced %d findings, want 0: %+v", len(report.Findings), report.Findings)
	}
	if len(report.Endpoints) == 0 {
		t.Fatal("discovery-only recorded no endpoints")
	}
	if len(report.Technologies) == 0 {
		t.Fatal("discovery-only recorded no technologies")
	}
	var found bool
	for _, c := range report.CookiesObserved {
		if c.Name == "PHPSESSID" {
			found = true
			if c.HTTPOnly || c.Secure || c.SameSite {
				t.Errorf("cookie attributes misreported: %+v", c)
			}
			if !c.SessionLike {
				t.Errorf("PHPSESSID should be flagged session-like")
			}
		}
	}
	if !found {
		t.Fatal("PHPSESSID not recorded in cookie observations")
	}
}

// A normal (non-discovery) scan of the same surface still assesses: it should
// produce at least one finding, confirming discovery-only is what suppresses it.
func TestNonDiscoveryScanStillAssessesSameSurface(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Set-Cookie", "PHPSESSID=abc123; Path=/")
		w.Write([]byte(`<html><a href="/a.php">a</a></html>`))
	}))
	defer srv.Close()

	report, err := Run(context.Background(), Config{Target: srv.URL + "/", RulesDir: t.TempDir(), MaxPages: 3})
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Findings) == 0 {
		t.Fatal("expected the normal scan to assess the missing cookie attributes")
	}
}

// Passive (discovery-only) credential login must be allowed without -active
// -authorize-lab, authenticate, and crawl the authenticated attack surface.
func TestDiscoveryOnlyCredentialLoginMapsAuthenticatedSurface(t *testing.T) {
	loginForm := `<form method="POST" action="/app/login.php">` +
		`<input type="text" name="username"><input type="password" name="password">` +
		`<input type="submit" name="go" value="Login"></form>`
	mux := http.NewServeMux()
	mux.HandleFunc("/app/login.php", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			_ = r.ParseForm()
			if r.FormValue("username") == "admin" && r.FormValue("password") == "secret" {
				http.SetCookie(w, &http.Cookie{Name: "SESSID", Value: "ok", Path: "/"})
				w.Header().Set("Location", "/app/")
				w.WriteHeader(302)
				return
			}
			w.WriteHeader(401)
			return
		}
		w.Write([]byte("<html>" + loginForm + "</html>"))
	})
	authed := func(r *http.Request) bool {
		c, err := r.Cookie("SESSID")
		return err == nil && c.Value == "ok"
	}
	mux.HandleFunc("/app/secret.php", func(w http.ResponseWriter, r *http.Request) {
		if !authed(r) {
			w.Header().Set("Location", "/app/login.php")
			w.WriteHeader(302)
			return
		}
		w.Write([]byte("<html>secret area for members</html>"))
	})
	mux.HandleFunc("/app/", func(w http.ResponseWriter, r *http.Request) {
		if authed(r) {
			w.Write([]byte(`<html>Welcome dashboard <a href="/app/secret.php">secret</a></html>`))
			return
		}
		w.Write([]byte("<html>Please log in" + loginForm + "</html>"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	t.Setenv("DOT_USER", "admin")
	t.Setenv("DOT_PASS", "secret")
	report, err := Run(context.Background(), Config{
		Target: srv.URL + "/app/", DiscoveryOnly: true, Scope: "path", MaxPages: 10, MaxRequests: 40,
		MutillidaeUserEnv: "DOT_USER", MutillidaePasswordEnv: "DOT_PASS",
	})
	if err != nil {
		t.Fatalf("discovery-only credential login failed: %v", err)
	}
	if len(report.Findings) != 0 {
		t.Fatalf("discovery-only credential scan produced findings: %+v", report.Findings)
	}
	var sawSecret bool
	for _, e := range report.Endpoints {
		if strings.Contains(e.URL, "/app/secret.php") {
			sawSecret = true
		}
	}
	if !sawSecret {
		t.Errorf("authenticated-only endpoint /app/secret.php was not discovered: %+v", report.Endpoints)
	}
}
