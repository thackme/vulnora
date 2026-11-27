package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Mutillidae-style pages may legitimately have a password input even while
// logged in. Auth verification must rely on an authenticated-only marker.
func TestV0911PasswordFormDoesNotInvalidateAuthenticatedMarker(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path == "/mutillidae/" {
			if c, err := r.Cookie("PHPSESSID"); err == nil && c.Value == "valid" {
				w.Write([]byte(`<html><div>Logged In Admin</div><form><input type="password" name="password"></form></html>`))
			} else {
				w.Write([]byte(`<html><form action="login.php"><input type="password"></form></html>`))
			}
			return
		}
		if r.URL.Path == "/mutillidae/index.php" {
			w.Write([]byte(`<html><div class="page-title">User Lookup (SQL)</div><form><input type="password"></form></html>`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	t.Setenv("VULNORA_TEST_MUTILLIDAE_COOKIE", "PHPSESSID=valid")
	cfg := Config{
		Target: srv.URL + "/mutillidae/index.php?page=user-info.php",
		Scope:  "path", MaxPages: 1, MaxRequests: 8,
		RulesDir: t.TempDir(), WorkflowsDir: t.TempDir(),
		SessionCookieEnv:    "VULNORA_TEST_MUTILLIDAE_COOKIE",
		SessionVerifyURL:    srv.URL + "/mutillidae/",
		SessionVerifyMarker: "Logged In Admin",
	}
	rep, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if rep.AuthStatus != "authenticated_verified_with_cookie" || rep.Status != "completed" || rep.Stats.PagesCrawled != 1 {
		t.Fatalf("expected authenticated scan: status=%s auth=%s stats=%+v errors=%v", rep.Status, rep.AuthStatus, rep.Stats, rep.Errors)
	}
}

func TestV0911AnonymousMarkerStillFailsClosed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte(`<html>Logged In Admin<input type="password"></html>`))
	}))
	defer srv.Close()
	t.Setenv("VULNORA_TEST_MUTILLIDAE_COOKIE", "PHPSESSID=valid")
	rep, err := Run(context.Background(), Config{
		Target: srv.URL + "/mutillidae/index.php?page=user-info.php",
		Scope:  "path", MaxPages: 1, RulesDir: t.TempDir(), WorkflowsDir: t.TempDir(),
		SessionCookieEnv: "VULNORA_TEST_MUTILLIDAE_COOKIE", SessionVerifyURL: srv.URL + "/mutillidae/", SessionVerifyMarker: "Logged In Admin",
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.AuthStatus != "session-verification-failed" || rep.Status != "partial" || rep.Stats.PagesCrawled != 0 {
		t.Fatalf("anonymous marker must fail closed: %+v", rep)
	}
}
