// Package r8lifecycle runs a strictly loopback-only, disposable PHP session control.
// It does not test production logouts and never exposes session identifiers.
package r8lifecycle

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"time"
)

const Marker = "VULNORA_R8_AUTHORIZED_MARKER"
const fixturePath = "/r8-session-fixture.php"
const cookieName = "VULNORA_R8_SID"

// Result deliberately contains no cookies, session IDs, response bodies, or request headers.
type Result struct {
	Outcome                string `json:"outcome"`
	Reason                 string `json:"reason"`
	Requests               int    `json:"requests"`
	AnonymousStatus        int    `json:"anonymous_status"`
	LoginStatus            int    `json:"login_status"`
	ProtectedStatus        int    `json:"protected_status"`
	LogoutStatus           int    `json:"logout_status"`
	AfterLogoutStatus      int    `json:"after_logout_status"`
	ReplayStatus           int    `json:"replay_status"`
	SessionRotated         bool   `json:"session_rotated"`
	AuthenticatedAccess    bool   `json:"authenticated_access"`
	OldSessionReplayDenied bool   `json:"old_session_replay_denied"`
	PreLoginReplayDenied   bool   `json:"pre_login_replay_denied"`
}

func Eligible(raw string) bool {
	u, e := url.Parse(raw)
	return e == nil && u.Scheme == "http" && u.Hostname() == "127.0.0.1" && u.Port() != "" && u.User == nil && u.EscapedPath() == fixturePath && u.RawQuery == "" && u.Fragment == ""
}

func Run(ctx context.Context, target string, timeout time.Duration) (Result, error) {
	r := Result{Outcome: "inconclusive", Reason: "bounded session controls did not establish all prerequisites"}
	if !Eligible(target) {
		return r, errors.New("R8 lifecycle only permits an exact loopback PHP fixture URL")
	}
	if timeout <= 0 || timeout > 15*time.Second {
		timeout = 5 * time.Second
	}
	// Disable redirects and ambient proxy settings; no scanner or browser cookies are shared.
	jar, _ := cookiejar.New(nil)
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.DisableKeepAlives = true
	transport.DialContext = func(c context.Context, network, address string) (net.Conn, error) {
		host, port, e := net.SplitHostPort(address)
		if e != nil || host != "127.0.0.1" {
			return nil, errors.New("R8 connection escaped loopback")
		}
		return (&net.Dialer{Timeout: timeout}).DialContext(c, "tcp", net.JoinHostPort(host, port))
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Jar: jar, Transport: transport, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	base, _ := url.Parse(target)
	call := func(c *http.Client, action, method string) (int, string, error) {
		if r.Requests >= 7 {
			return 0, "", errors.New("R8 request ceiling reached")
		}
		dest := *base
		dest.RawQuery = "action=" + action
		req, e := http.NewRequestWithContext(ctx, method, dest.String(), nil)
		if e != nil {
			return 0, "", e
		}
		req.Header.Set("User-Agent", "vulnora/r8-controlled-fixture")
		r.Requests++
		res, e := c.Do(req)
		if e != nil {
			return 0, "", errors.New("R8 fixture request failed")
		}
		defer res.Body.Close()
		data, e := io.ReadAll(io.LimitReader(res.Body, 1025))
		if e != nil || len(data) > 1024 {
			return 0, "", errors.New("R8 response size exceeded")
		}
		return res.StatusCode, string(data), nil
	}
	fail := func(reason string) (Result, error) { r.Reason = reason; return r, nil }
	s, b, e := call(client, "protected", "GET")
	if e != nil {
		return fail("anonymous preflight request unavailable")
	}
	r.AnonymousStatus = s
	if s != 401 || strings.Contains(b, Marker) {
		return fail("anonymous protected-resource denial not verified")
	}
	old := jar.Cookies(base)
	oldValue := ""
	for _, c := range old {
		if c.Name == cookieName {
			oldValue = c.Value
		}
	}
	if oldValue == "" {
		return fail("pre-login fixture session cookie unavailable")
	}
	s, b, e = call(client, "login", "POST")
	if e != nil {
		return fail("disposable login request unavailable")
	}
	r.LoginStatus = s
	if s != 200 || b != "VULNORA_R8_LOGIN_SUCCESS" {
		return fail("disposable login response not verified")
	}
	newValue := ""
	for _, c := range jar.Cookies(base) {
		if c.Name == cookieName {
			newValue = c.Value
		}
	}
	r.SessionRotated = newValue != "" && oldValue != newValue
	if !r.SessionRotated {
		return fail("session rotation not observed")
	}
	// Rotation is not sufficient by itself: an application might issue a new
	// session cookie while leaving the old anonymous session authorized.
	// Replay the original cookie in an isolated jar with no shared credentials.
	preLoginJar, _ := cookiejar.New(nil)
	preLoginJar.SetCookies(base, []*http.Cookie{{Name: cookieName, Value: oldValue, Path: "/"}})
	preLoginClient := *client
	preLoginClient.Jar = preLoginJar
	s, b, e = call(&preLoginClient, "protected", "GET")
	if e != nil {
		return fail("pre-login session replay request unavailable")
	}
	r.PreLoginReplayDenied = s == 401 && !strings.Contains(b, Marker)
	if !r.PreLoginReplayDenied {
		return fail("pre-login session remained authorized after rotation")
	}
	s, b, e = call(client, "protected", "GET")
	if e != nil {
		return fail("authenticated resource request unavailable")
	}
	r.ProtectedStatus = s
	r.AuthenticatedAccess = s == 200 && b == Marker
	if !r.AuthenticatedAccess {
		return fail("authenticated marker prerequisite not verified")
	}
	s, b, e = call(client, "logout", "POST")
	if e != nil {
		return fail("disposable logout request unavailable")
	}
	r.LogoutStatus = s
	if s != 200 || b != "VULNORA_R8_LOGOUT_SUCCESS" {
		return fail("logout acknowledgement not verified")
	}
	s, b, e = call(client, "protected", "GET")
	if e != nil {
		return fail("post-logout resource request unavailable")
	}
	r.AfterLogoutStatus = s
	if s != 401 || strings.Contains(b, Marker) {
		return fail("post-logout access denial not verified")
	}
	replayJar, _ := cookiejar.New(nil)
	replayJar.SetCookies(base, []*http.Cookie{{Name: cookieName, Value: newValue, Path: "/"}})
	replayClient := *client
	replayClient.Jar = replayJar
	s, b, e = call(&replayClient, "protected", "GET")
	if e != nil {
		return fail("old-session replay request unavailable")
	}
	r.ReplayStatus = s
	r.OldSessionReplayDenied = s == 401 && !strings.Contains(b, Marker)
	if !r.OldSessionReplayDenied {
		return fail("old authenticated session was not conclusively denied")
	}
	r.Outcome = "controls_observed"
	r.Reason = "isolated loopback PHP lifecycle controls verified; no session vulnerability demonstrated"
	return r, nil
}
