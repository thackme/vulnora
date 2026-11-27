// v09948xampp verifies limited, authorized XAMPP application behavior on one
// explicitly configured lab VM. It does not run vulnerability payloads.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type check struct {
	Name       string `json:"name"`
	Status     string `json:"status"`
	HTTPStatus int    `json:"http_status,omitempty"`
	Detail     string `json:"detail"`
	BodySHA256 string `json:"body_sha256,omitempty"`
	DurationMS int64 `json:"duration_ms,omitempty"`
}
type appResult struct {
	Name     string  `json:"name"`
	Base     string  `json:"base"`
	Checks   []check `json:"checks"`
	Requests int     `json:"requests"`
	Decision string  `json:"decision"`
}
type report struct {
	SchemaVersion int         `json:"schema_version"`
	Decision      string      `json:"decision"`
	Target        string      `json:"target"`
	Applications  []appResult `json:"applications"`
	Pending       []string    `json:"pending"`
}

func targetBase(raw, allow string) (string, error) {
	u, e := url.Parse(raw)
	if e != nil {
		return "", e
	}
	if u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" && u.Path != "/" {
		return "", errors.New("target must be a plain http origin")
	}
	host := u.Hostname()
	if host != "127.0.0.1" && (allow == "" || host != allow) {
		return "", errors.New("target host not explicitly allowlisted")
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsPrivate() && !ip.IsLoopback() {
		return "", errors.New("target must be a literal private lab IP")
	}
	port := u.Port()
	if port == "" {
		port = "80"
	}
	n, e := strconv.Atoi(port)
	if e != nil || n < 1 || n > 65535 {
		return "", errors.New("invalid port")
	}
	return "http://" + net.JoinHostPort(host, port), nil
}
func safeRequestURL(base, path string) (string, error) {
	u, e := url.Parse(path)
	if e != nil || u == nil || !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") || u.IsAbs() || u.Host != "" || u.Fragment != "" || strings.Contains(path, "\\") || strings.ContainsAny(path, "\r\n") || strings.Contains(strings.ToLower(path), "%2e") || strings.Contains(u.Path, "..") {
		return "", errors.New("unsafe application path")
	}
	if !strings.HasPrefix(u.Path, "/dvwa/") && !strings.HasPrefix(u.Path, "/mutillidae/") {
		return "", errors.New("request outside authorized application prefixes")
	}
	return base + path, nil
}
func clientWithTimeout(timeout time.Duration) *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Timeout: timeout, Jar: jar, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}, CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }}
}
func fetch(ctx context.Context, c *http.Client, base, method, path string, form url.Values) (int, string, string, error) {
	target, e := safeRequestURL(base, path)
	if e != nil {
		return 0, "", "", e
	}
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, e := http.NewRequestWithContext(ctx, method, target, body)
	if e != nil {
		return 0, "", "", e
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, e := c.Do(req)
	if e != nil {
		return 0, "", "", e
	}
	defer resp.Body.Close()
	// The test never exports response bodies. A 256 KiB bound accommodates DVWA pages.
	b, e := io.ReadAll(io.LimitReader(resp.Body, 256*1024+1))
	if e != nil {
		return 0, "", "", e
	}
	if len(b) > 256*1024 {
		return 0, "", "", errors.New("response exceeds 256 KiB")
	}
	h := sha256.Sum256(b)
	return resp.StatusCode, string(b), hex.EncodeToString(h[:]), nil
}

var inputRE = regexp.MustCompile(`(?is)<input\b[^>]*>`)
var attrRE = regexp.MustCompile(`(?i)\b([\w-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)

func tokenFromHTML(body string) string {
	for _, tag := range inputRE.FindAllString(body, -1) {
		attrs := map[string]string{}
		for _, m := range attrRE.FindAllStringSubmatch(tag, -1) {
			v := m[2]
			if v == "" {
				v = m[3]
			}
			if v == "" {
				v = m[4]
			}
			attrs[strings.ToLower(m[1])] = v
		}
		if attrs["name"] == "user_token" {
			return attrs["value"]
		}
	}
	return ""
}
func record(a *appResult, name string, status int, hash string, ok bool, detail string) {
	s := "failed"
	if ok {
		s = "passed"
	}
	a.Checks = append(a.Checks, check{Name: name, Status: s, HTTPStatus: status, Detail: detail, BodySHA256: hash})
}
func run(ctx context.Context, base string, auth bool) report {
	return runWithTimeout(ctx, base, auth, 8*time.Second)
}
func runWithTimeout(ctx context.Context, base string, auth bool, mutTimeout time.Duration) report {
	r := report{SchemaVersion: 1, Decision: "review_required", Target: base, Pending: []string{"Application smoke checks do not validate R1-R9 vulnerability detection, exploitability, or production compatibility.", "R2 native-memory and CGI-specific prerequisites remain unresolved.", "Independent category acceptance, XAMPP deployment provenance and mentor approval remain required."}}
	dv := appResult{Name: "dvwa", Base: base + "/dvwa/", Decision: "review_required"}
	mut := appResult{Name: "mutillidae", Base: base + "/mutillidae/", Decision: "review_required"}
	dc := clientWithTimeout(8*time.Second)
	mc := clientWithTimeout(mutTimeout)
	request := func(a *appResult, c *http.Client, name, method, path string, form url.Values) (int, string, string, bool) {
		if a.Requests >= 8 {
			record(a, name, 0, "", false, "eight-request budget exhausted")
			return 0, "", "", false
		}
		a.Requests++
		start := time.Now()
		st, body, hash, e := fetch(ctx, c, base, method, path, form)
		elapsed := time.Since(start).Milliseconds()
		if e != nil {
			record(a, name, 0, "", false, fmt.Sprintf("request failed after %d ms: %v", elapsed, e))
			a.Checks[len(a.Checks)-1].DurationMS = elapsed
			return 0, "", "", false
		}
		return st, body, hash, true
	}
	st, body, h, ok := request(&dv, dc, "dvwa_public_login", "GET", "/dvwa/login.php", nil)
	recordIf := func(a *appResult, name string, st int, h string, passed bool, detail string) {
		record(a, name, st, h, passed, detail)
	}
	if ok {
		recordIf(&dv, "dvwa_login_page", st, h, st == 200 && strings.Contains(strings.ToLower(body), "password"), "DVWA login page available and form markup observed")
	}
	st, _, h, ok = request(&dv, dc, "dvwa_guest_guard", "GET", "/dvwa/index.php", nil)
	if ok {
		recordIf(&dv, "dvwa_guest_guard", st, h, st == 301 || st == 302 || st == 303 || st == 401 || st == 403, "Guest access to DVWA index restricted")
	}
	if auth {
		user, pass := os.Getenv("VULNORA_DVWA_USER"), os.Getenv("VULNORA_DVWA_PASSWORD")
		if user == "" || pass == "" {
			dv.Checks = append(dv.Checks, check{Name: "dvwa_auth_flow", Status: "unavailable", Detail: "VULNORA_DVWA_USER and VULNORA_DVWA_PASSWORD not set"})
		} else {
			st, page, h, ok := request(&dv, dc, "dvwa_login_refresh", "GET", "/dvwa/login.php", nil)
			if ok {
				tok := tokenFromHTML(page)
				if st != 200 || tok == "" {
					recordIf(&dv, "dvwa_token_extract", st, h, false, "CSRF user_token absent; login not attempted")
				} else {
					recordIf(&dv, "dvwa_token_extract", st, h, true, "Session-bound CSRF login token extracted (not exported)")
					form := url.Values{"username": {user}, "password": {pass}, "Login": {"Login"}, "user_token": {tok}}
					st, _, h, ok = request(&dv, dc, "dvwa_login_post", "POST", "/dvwa/login.php", form)
					if ok {
						recordIf(&dv, "dvwa_login_post", st, h, st == 302 || st == 303, "CSRF-protected login POST returns expected redirect")
						st, page, h, ok = request(&dv, dc, "dvwa_authenticated_get", "GET", "/dvwa/index.php", nil)
						if ok {
							valid := st == 200 && !strings.Contains(strings.ToLower(page), "name=\"password\"")
							recordIf(&dv, "dvwa_authenticated_get", st, h, valid, "Session-aware authenticated page reached")
						}
					}
				}
			}
		}
	} else {
		r.Pending = append(r.Pending, "DVWA authentication not requested; run with -auth and dedicated test credentials")
	}
	st, body, h, ok = request(&mut, mc, "mutillidae_home", "GET", "/mutillidae/index.php?page=home.php", nil)
	if ok {
		recordIf(&mut, "mutillidae_home", st, h, st == 200 && len(body) > 0, "Mutillidae index.php route with query parameter rendered")
	}
	st, body, h, ok = request(&mut, mc, "mutillidae_login_route", "GET", "/mutillidae/index.php?page=login.php", nil)
	if ok {
		recordIf(&mut, "mutillidae_login_route", st, h, st == 200 && len(body) > 0, "Mutillidae alternate page route rendered")
	}
	for _, a := range []*appResult{&dv, &mut} {
		passed := len(a.Checks) > 0
		for _, ch := range a.Checks {
			if ch.Status != "passed" {
				passed = false
			}
		}
		if passed {
			a.Decision = "passed_scoped"
		} else {
			a.Decision = "review_required"
		}
	}
	r.Applications = []appResult{dv, mut}
	return r
}
func main() {
	target := flag.String("base", "http://192.168.28.130", "authorized XAMPP VM origin")
	allow := flag.String("allow-host", "192.168.28.130", "exact authorized private lab IP")
	authorize := flag.Bool("authorize-lab", false, "confirm authorization for this target")
	auth := flag.Bool("auth", false, "perform CSRF-aware DVWA login with environment credentials")
	out := flag.String("output", "v09948-xampp-review.json", "JSON report")
	mutTimeout := flag.Duration("mutillidae-timeout", 30*time.Second, "per-request timeout for slow Mutillidae PHP pages (1s to 60s)")
	flag.Parse()
	if *mutTimeout < time.Second || *mutTimeout > 60*time.Second {
		fmt.Fprintln(os.Stderr, "-mutillidae-timeout must be between 1s and 60s")
		os.Exit(2)
	}
	if !*authorize {
		fmt.Fprintln(os.Stderr, "-authorize-lab required")
		os.Exit(2)
	}
	base, e := targetBase(*target, *allow)
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(2)
	}
	r := runWithTimeout(context.Background(), base, *auth, *mutTimeout)
	b, e := json.MarshalIndent(r, "", "  ")
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	if e = os.WriteFile(*out, append(b, '\n'), 0600); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	for _, a := range r.Applications {
		fmt.Printf("%s: %s (%d requests)\n", a.Name, a.Decision, a.Requests)
	}
	fmt.Printf("v0.99.48 XAMPP: %s; %s\n", r.Decision, *out)
	for _, a := range r.Applications {
		if a.Decision != "passed_scoped" {
			os.Exit(1)
		}
	}
}
