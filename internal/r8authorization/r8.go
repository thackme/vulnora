// Package r8authorization validates only disposable loopback PHP authorization fixtures.
// No real user sessions, credentials or response bodies enter scan evidence.
package r8authorization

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

const PositivePath = "/r8-authorization-vulnerable.php"
const NegativePath = "/r8-authorization-secure.php"

type Result struct {
	Outcome                  string
	Reason                   string
	Requests                 int
	PositiveUnauthorizedRead bool
	NegativeDenied           bool
}

func Eligible(raw string) bool {
	u, e := url.Parse(raw)
	return e == nil && u.Scheme == "http" && u.Hostname() == "127.0.0.1" && u.Port() != "" && u.User == nil && u.EscapedPath() == PositivePath && u.RawQuery == "" && u.Fragment == ""
}
func Run(ctx context.Context, raw string, timeout time.Duration) (Result, error) {
	r := Result{Outcome: "inconclusive", Reason: "R8 cross-owner effect not verified"}
	if !Eligible(raw) {
		return r, errors.New("R8 authorization fixture requires exact loopback URL")
	}
	if timeout <= 0 || timeout > 15*time.Second {
		timeout = 5 * time.Second
	}
	base, _ := url.Parse(raw)
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.DisableKeepAlives = true
	transport.DialContext = func(c context.Context, network, address string) (net.Conn, error) {
		h, port, e := net.SplitHostPort(address)
		if e != nil || h != "127.0.0.1" {
			return nil, errors.New("R8 off-loopback denied")
		}
		return (&net.Dialer{Timeout: timeout}).DialContext(c, "tcp", net.JoinHostPort(h, port))
	}
	defer transport.CloseIdleConnections()
	for _, variant := range []struct {
		path       string
		vulnerable bool
	}{{PositivePath, true}, {NegativePath, false}} {
		jar, _ := cookiejar.New(nil)
		client := &http.Client{Jar: jar, Transport: transport, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		call := func(method, query string) (int, string, error) {
			if r.Requests >= 8 {
				return 0, "", errors.New("R8 8-request ceiling")
			}
			dest := *base
			dest.Path = variant.path
			dest.RawQuery = query
			var body io.Reader
			if method == "POST" {
				body = strings.NewReader("account=alice")
			}
			req, e := http.NewRequestWithContext(ctx, method, dest.String(), body)
			if e != nil {
				return 0, "", e
			}
			if method == "POST" {
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			}
			r.Requests++
			resp, e := client.Do(req)
			if e != nil {
				return 0, "", errors.New("R8 fixture request failed")
			}
			defer resp.Body.Close()
			b, e := io.ReadAll(io.LimitReader(resp.Body, 1025))
			if e != nil || len(b) > 1024 {
				return 0, "", errors.New("R8 oversized response")
			}
			return resp.StatusCode, string(b), nil
		}
		s, b, e := call("GET", "owner=bob")
		if e != nil {
			return r, e
		}
		if s != 401 || strings.Contains(b, "VULNORA_R8_BOB_PRIVATE_DUMMY_MARKER") {
			return r, nil
		}
		s, b, e = call("POST", "action=login")
		if e != nil {
			return r, e
		}
		if s != 200 || b != "VULNORA_R8_ALICE_LOGGED_IN" {
			return r, nil
		}
		s, b, e = call("GET", "owner=alice")
		if e != nil {
			return r, e
		}
		if s != 200 || b != "VULNORA_R8_ALICE_PRIVATE_DUMMY_MARKER" {
			return r, nil
		}
		s, b, e = call("GET", "owner=bob")
		if e != nil {
			return r, e
		}
		if variant.vulnerable {
			r.PositiveUnauthorizedRead = s == 200 && b == "VULNORA_R8_BOB_PRIVATE_DUMMY_MARKER"
			if !r.PositiveUnauthorizedRead {
				return r, nil
			}
		}
		if !variant.vulnerable {
			r.NegativeDenied = s == 403 && !strings.Contains(b, "VULNORA_R8_BOB_PRIVATE_DUMMY_MARKER")
			if !r.NegativeDenied {
				return r, nil
			}
		}
	}
	r.Outcome = "bounded_cross_owner_access_verified"
	r.Reason = "isolated Alice session read Bob dummy marker only on positive fixture; patched counterpart denied access; no real account tested"
	return r, nil
}
