package scanner

import (
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
)

// sessionCookieFlags is a passive R8 detector. It inspects Set-Cookie
// headers already received during the crawl and reports session-like
// cookies that are missing HttpOnly, Secure (on HTTPS) or SameSite.
// Cookie values are never copied into evidence.
type sessionCookieFlags struct{}

func (sessionCookieFlags) ID() string { return "session-cookie-flags" }

// sessionCookieName reports whether a cookie name looks like a session or
// authentication token. PHP's default is PHPSESSID; frameworks commonly use
// names containing sess, sid, auth or token.
func sessionCookieName(name string) bool {
	n := strings.ToLower(name)
	if n == "phpsessid" {
		return true
	}
	for _, part := range []string{"sess", "sid", "auth", "token", "login", "remember"} {
		if strings.Contains(n, part) {
			return true
		}
	}
	return false
}

// recordCookieObservations captures, for pure reconnaissance, the NAME and
// security attributes of each cookie set during the crawl. Values are never
// stored and no judgement is made about missing attributes — it is discovery,
// not assessment. Each distinct cookie name is recorded once.
func recordCookieObservations(resp Response, seen map[string]bool, report *Report) {
	if resp.Header == nil || len(resp.Header.Values("Set-Cookie")) == 0 {
		return
	}
	for _, c := range (&http.Response{Header: resp.Header}).Cookies() {
		if c.Name == "" || seen[c.Name] {
			continue
		}
		seen[c.Name] = true
		report.CookiesObserved = append(report.CookiesObserved, CookieObservation{
			Name:        c.Name,
			HTTPOnly:    c.HttpOnly,
			Secure:      c.Secure,
			SameSite:    c.SameSite != 0 && c.SameSite != http.SameSiteDefaultMode,
			SessionLike: sessionCookieName(c.Name),
		})
	}
}

func (sessionCookieFlags) Check(resp Response) []Finding {
	if resp.Header == nil || len(resp.Header.Values("Set-Cookie")) == 0 {
		return nil
	}
	u, err := url.Parse(resp.URL)
	if err != nil {
		return nil
	}
	https := strings.EqualFold(u.Scheme, "https")
	var out []Finding
	for _, c := range (&http.Response{Header: resp.Header}).Cookies() {
		if c.Value == "" || !sessionCookieName(c.Name) {
			continue
		}
		// A cookie being deleted (expired / Max-Age<0) is not an issued session.
		if c.MaxAge < 0 {
			continue
		}
		missing := []string{}
		if !c.HttpOnly {
			missing = append(missing, "HttpOnly")
		}
		if https && !c.Secure {
			missing = append(missing, "Secure")
		}
		if c.SameSite == 0 || c.SameSite == http.SameSiteDefaultMode {
			missing = append(missing, "SameSite")
		}
		if c.SameSite == http.SameSiteNoneMode && !c.Secure {
			missing = append(missing, "Secure (required with SameSite=None)")
		}
		if len(missing) == 0 {
			continue
		}
		sort.Strings(missing)
		severity := "low"
		if !c.HttpOnly {
			severity = "medium"
		}
		path := c.Path
		if path == "" || !strings.HasPrefix(path, "/") {
			path = "/"
		}
		scope := u.Scheme + "://" + u.Host + path
		out = append(out, Finding{
			RuleID:          "session-cookie-flags",
			VulnerabilityID: "php.session_cookie_flags",
			Name:            "Session cookie missing security attributes",
			Severity:        severity,
			Status:          "confirmed",
			URL:             scope,
			Parameter:       c.Name,
			Evidence:        fmt.Sprintf("Set-Cookie for session-like cookie %q lacks: %s. Cookie value not recorded.", c.Name, strings.Join(missing, ", ")),
			VerifiedEffect:  "Cookie attributes observed directly in the HTTP response; session theft or CSRF were not attempted",
			ExploitabilityStatus: "bounded_effect_verified",
			Description:     "Session cookies without HttpOnly can be read by injected script; without Secure they can travel over plain HTTP; without SameSite they are sent on cross-site requests, which widens CSRF exposure.",
			Remediation:     "Set session.cookie_httponly=1, session.cookie_secure=1 (HTTPS sites) and session.cookie_samesite=Lax or Strict in php.ini, or pass the same options to session_set_cookie_params()/setcookie().",
		})
	}
	return out
}

func redactQuery(u *url.URL) string {
	v := *u
	v.RawQuery = ""
	v.Fragment = ""
	v.User = nil
	return v.String()
}
