package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestP350SessionVerificationStatuses(t *testing.T) {
	tests := []struct {
		name          string
		anonymousCode int
		anonymousBody string
		validCookie   bool
		wantVerified  bool
	}{
		{name: "anonymous_401_is_valid_denial", anonymousCode: http.StatusUnauthorized, wantVerified: true, validCookie: true},
		{name: "anonymous_403_is_valid_denial", anonymousCode: http.StatusForbidden, wantVerified: true, validCookie: true},
		{name: "anonymous_200_without_marker", anonymousCode: http.StatusOK, anonymousBody: "PUBLIC_LOGIN", wantVerified: true, validCookie: true},
		{name: "anonymous_200_leaks_marker", anonymousCode: http.StatusOK, anonymousBody: "P350_PRIVATE_MARKER", wantVerified: false, validCookie: true},
		{name: "anonymous_500_fails_closed", anonymousCode: http.StatusInternalServerError, wantVerified: false, validCookie: true},
		{name: "invalid_cookie_fails_closed", anonymousCode: http.StatusUnauthorized, wantVerified: false, validCookie: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/app/protected" {
					if r.Header.Get("Cookie") == "p350=valid" {
						w.WriteHeader(http.StatusOK)
						_, _ = w.Write([]byte("P350_PRIVATE_MARKER"))
						return
					}
					w.WriteHeader(tc.anonymousCode)
					_, _ = w.Write([]byte(tc.anonymousBody))
					return
				}
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("<html><body>Public lab index</body></html>"))
			}))
			defer srv.Close()
			cookie := "p350=invalid"
			if tc.validCookie {
				cookie = "p350=valid"
			}
			rep, err := Run(context.Background(), Config{
				Target: srv.URL + "/app/", Scope: "path",
				Cookie:              cookie,
				SessionVerifyURL:    srv.URL + "/app/protected",
				SessionVerifyMarker: "P350_PRIVATE_MARKER",
				RulesDir:            t.TempDir(), WorkflowsDir: t.TempDir(),
				MaxPages: 1, MaxRequests: 20, DisableAutoProbes: true,
			})
			if err != nil {
				t.Fatalf("scan failed: %v", err)
			}
			if tc.wantVerified {
				if rep.AuthStatus != "authenticated_verified_with_cookie" || rep.Status != "completed" {
					t.Fatalf("expected verified session: status=%s auth=%s diagnostics=%+v", rep.Status, rep.AuthStatus, rep.SessionVerification)
				}
			} else {
				if rep.AuthStatus != "session-verification-failed" || rep.Status != "partial" || rep.Stats.PagesCrawled != 0 {
					t.Fatalf("expected fail closed: status=%s auth=%s pages=%d diagnostics=%+v", rep.Status, rep.AuthStatus, rep.Stats.PagesCrawled, rep.SessionVerification)
				}
			}
		})
	}
}
