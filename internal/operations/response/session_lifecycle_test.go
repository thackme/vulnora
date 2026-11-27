package response

import (
	"context"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"net/http"
	"testing"
)

func TestSessionCookieIssued(t *testing.T) {
	st := contract.Step{Input: "issued", Value: "PHPSESSID"}
	for _, tc := range []struct {
		name, header, url string
		status            int
		want              bool
	}{
		{"server cookie", "PHPSESSID=opaque_id; Path=/; HttpOnly; SameSite=Lax", "http://127.0.0.1/", 200, true},
		{"no httponly", "PHPSESSID=opaque_id; Path=/; SameSite=Lax", "http://127.0.0.1/", 200, false},
		{"no samesite", "PHPSESSID=opaque_id; Path=/; HttpOnly", "http://127.0.0.1/", 200, false},
		{"empty cookie", "PHPSESSID=; Path=/; HttpOnly; SameSite=Lax", "http://127.0.0.1/", 200, false},
		{"secure required for HTTPS", "PHPSESSID=opaque_id; HttpOnly; SameSite=Lax", "https://localhost/", 200, false},
		{"HTTPS secure", "PHPSESSID=opaque_id; HttpOnly; Secure; SameSite=Strict", "https://localhost/", 200, true},
		{"other cookie", "OTHER=opaque_id; HttpOnly; SameSite=Lax", "http://127.0.0.1/", 200, false},
		{"failed login", "PHPSESSID=opaque_id; HttpOnly; SameSite=Lax", "http://127.0.0.1/", 403, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			headers := http.Header{}
			headers.Add("Set-Cookie", tc.header)
			got, err := SessionCookieIssued(st, map[string]any{"issued": contract.Response{URL: tc.url, Status: tc.status, Headers: headers}}, nil, context.Background())
			if err != nil || got != tc.want {
				t.Fatalf("got %v, err %v, want %v", got, err, tc.want)
			}
		})
	}
}
func TestSessionInvalidationObserved(t *testing.T) {
	s := contract.Step{Input: "after", Baseline: "before", Value: "AUTH_MARKER"}
	before := contract.Response{URL: "https://example.test/protected", AuthContext: "user", Status: 200, Body: "AUTH_MARKER"}
	after := contract.Response{URL: before.URL, AuthContext: "user", Status: 401, Body: "ACCESS_DENIED"}
	cases := []struct {
		name     string
		old, new contract.Response
		want     bool
	}{
		{"expired", before, after, true},
		{"still active", before, contract.Response{URL: before.URL, AuthContext: "user", Status: 200, Body: "AUTH_MARKER"}, false},
		{"public marker", contract.Response{URL: before.URL, AuthContext: "user", Status: 200, Body: "public"}, after, false},
		{"wrong resource", before, contract.Response{URL: "https://example.test/another", AuthContext: "user", Status: 401}, false},
		{"different context", before, contract.Response{URL: before.URL, AuthContext: "other", Status: 401}, false},
		{"anonymous", contract.Response{URL: before.URL, AuthContext: "anonymous", Status: 200, Body: "AUTH_MARKER"}, after, false},
		{"200 login page", before, contract.Response{URL: before.URL, AuthContext: "user", Status: 200, Body: "Please log in"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := SessionInvalidationObserved(s, map[string]any{"before": tc.old, "after": tc.new}, nil, context.Background())
			if err != nil || got != tc.want {
				t.Fatalf("got %v err %v, want %v", got, err, tc.want)
			}
		})
	}
}
