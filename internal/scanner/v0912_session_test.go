package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestV0912AnonymousLoginRedirectIsValidNegativeControl(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/app/":
			if c, e := r.Cookie("PHPSESSID"); e == nil && c.Value == "valid" {
				w.Write([]byte("<html>Logged In Admin</html>"))
				return
			}
			http.Redirect(w, r, "/app/login.php", http.StatusFound)
		case "/app/login.php":
			w.Write([]byte("<html>login</html>"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	t.Setenv("VULNORA_TEST_SESSION0912", "PHPSESSID=valid")
	rep, err := Run(context.Background(), Config{Target: srv.URL + "/app/", Scope: "path", RulesDir: t.TempDir(), WorkflowsDir: t.TempDir(), MaxPages: 1, MaxRequests: 8, SessionCookieEnv: "VULNORA_TEST_SESSION0912", SessionVerifyURL: srv.URL + "/app/", SessionVerifyMarker: "Logged In Admin"})
	if err != nil {
		t.Fatal(err)
	}
	if rep.AuthStatus != "authenticated_verified_with_cookie" || rep.SessionVerification != nil {
		t.Fatalf("wanted successful cookie verification: %s %+v", rep.AuthStatus, rep.SessionVerification)
	}
}

func TestV0912FailedVerificationRecordsOnlyMetadata(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("<html>public</html>")) }))
	defer srv.Close()
	t.Setenv("VULNORA_TEST_SESSION0912", "PHPSESSID=very-secret-value")
	rep, err := Run(context.Background(), Config{Target: srv.URL + "/app/", Scope: "path", RulesDir: t.TempDir(), WorkflowsDir: t.TempDir(), MaxPages: 1, MaxRequests: 8, SessionCookieEnv: "VULNORA_TEST_SESSION0912", SessionVerifyURL: srv.URL + "/app/", SessionVerifyMarker: "Logged In Admin"})
	if err != nil {
		t.Fatal(err)
	}
	if rep.AuthStatus != "session-verification-failed" || rep.SessionVerification == nil || rep.SessionVerification.AuthHTTPStatus != 200 || rep.SessionVerification.AuthMarkerPresent {
		t.Fatalf("unexpected diagnostics: %+v", rep.SessionVerification)
	}
}
