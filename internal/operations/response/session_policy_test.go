package response

import (
	"context"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"net/http"
	"testing"
)

func sessionResponse(cookie string) contract.Response {
	h := http.Header{}
	if cookie != "" {
		h.Add("Set-Cookie", "PHPSESSID="+cookie+"; HttpOnly; SameSite=Lax")
	}
	return contract.Response{URL: "http://127.0.0.1:8080/session-lifecycle.php", Method: "GET", AuthContext: "authenticated", Status: 200, Headers: h}
}
func TestSessionIDRotated(t *testing.T) {
	s := contract.Step{Baseline: "before", Input: "after", Value: "PHPSESSID"}
	old := sessionResponse("old-secret")
	for _, tc := range []struct {
		name string
		next contract.Response
		want bool
	}{
		{"rotated", sessionResponse("new-secret"), true},
		{"unchanged", sessionResponse("old-secret"), false},
		{"no cookie", sessionResponse(""), false},
		{"anonymous", func() contract.Response { v := sessionResponse("different"); v.AuthContext = "anonymous"; return v }(), false},
		{"wrong resource", func() contract.Response { v := sessionResponse("different"); v.URL += "?other=1"; return v }(), false},
		{"not successful", func() contract.Response { v := sessionResponse("different"); v.Status = 401; return v }(), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := SessionIDRotated(s, map[string]any{"before": old, "after": tc.next}, nil, context.Background())
			if err != nil || got != tc.want {
				t.Fatalf("got %v err %v, want %v", got, err, tc.want)
			}
		})
	}
}
func TestSessionReuseDenied(t *testing.T) {
	s := contract.Step{Baseline: "before", Input: "after", TestedProof: "logout", Value: "AUTH"}
	before := sessionResponse("")
	before.Body = "AUTH"
	logout := before
	logout.Method = "POST"
	logout.Body = "logged out"
	after := before
	after.Status = 401
	after.Body = "ACCESS_DENIED"
	for _, tc := range []struct {
		name                  string
		before, logout, after contract.Response
		want                  bool
	}{
		{"denied", before, logout, after, true},
		{"still active", before, logout, before, false},
		{"login 200", before, logout, func() contract.Response { v := after; v.Status = 200; return v }(), false},
		{"bad logout", before, func() contract.Response { v := logout; v.Status = 500; return v }(), after, false},
		{"no logout step", before, func() contract.Response { v := logout; v.Method = "GET"; return v }(), after, false},
		{"different session", before, logout, func() contract.Response { v := after; v.AuthContext = "other"; return v }(), false},
		{"no previous access", func() contract.Response { v := before; v.Body = "public"; return v }(), logout, after, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := SessionReuseDenied(s, map[string]any{"before": tc.before, "logout": tc.logout, "after": tc.after}, nil, context.Background())
			if err != nil || got != tc.want {
				t.Fatalf("got %v err %v, want %v", got, err, tc.want)
			}
		})
	}
}
