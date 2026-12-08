package scanner

import (
	"net/http"
	"strings"
	"testing"
)

func cookieResp(rawURL string, setCookies ...string) Response {
	h := http.Header{}
	for _, c := range setCookies {
		h.Add("Set-Cookie", c)
	}
	return Response{URL: rawURL, StatusCode: 200, Header: h}
}

func TestSessionCookieFlagsMissingAll(t *testing.T) {
	got := sessionCookieFlags{}.Check(cookieResp("https://example.test/app/index.php?x=1", "PHPSESSID=abc123; path=/"))
	if len(got) != 1 {
		t.Fatalf("want 1 finding, got %d", len(got))
	}
	f := got[0]
	for _, want := range []string{"HttpOnly", "Secure", "SameSite"} {
		if !strings.Contains(f.Evidence, want) {
			t.Errorf("evidence missing %s: %s", want, f.Evidence)
		}
	}
	if strings.Contains(f.Evidence, "abc123") || strings.Contains(f.Evidence, "x=1") {
		t.Fatalf("evidence leaked cookie value or query: %s", f.Evidence)
	}
	if f.Severity != "medium" || f.URL != "https://example.test/" || f.Parameter != "PHPSESSID" {
		t.Fatalf("unexpected finding %+v", f)
	}
}

func TestSessionCookieFlagsHardenedAndIgnored(t *testing.T) {
	cases := []Response{
		cookieResp("https://example.test/", "PHPSESSID=a; Path=/; Secure; HttpOnly; SameSite=Lax"),
		cookieResp("http://example.test/", "PHPSESSID=a; Path=/; HttpOnly; SameSite=Strict"), // Secure not required on HTTP
		cookieResp("http://example.test/", "theme=dark; Path=/"),                            // not session-like
		cookieResp("http://example.test/", "PHPSESSID=deleted; Max-Age=0; Path=/"),          // deletion
	}
	for i, c := range cases {
		if got := (sessionCookieFlags{}).Check(c); len(got) != 0 {
			t.Errorf("case %d: unexpected findings %+v", i, got)
		}
	}
}

func TestSessionCookieFlagsSameSiteNoneNeedsSecure(t *testing.T) {
	got := sessionCookieFlags{}.Check(cookieResp("http://example.test/", "auth_token=a; HttpOnly; SameSite=None"))
	if len(got) != 1 || !strings.Contains(got[0].Evidence, "SameSite=None") || got[0].Severity != "low" {
		t.Fatalf("unexpected %+v", got)
	}
}
