// v09948real runs a bounded DVWA-low compatibility assessment using Vulnora's
// existing dedicated SQL and command operators; no release acceptance implied.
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
	"strings"
	"time"

	"github.com/YOUR_USERNAME/php-assessment/internal/dvwacmd"
	"github.com/YOUR_USERNAME/php-assessment/internal/dvwasql"
)

type Item struct {
	Area       string `json:"area"`
	Name       string `json:"name"`
	Status     string `json:"status"`
	HTTPStatus int    `json:"http_status,omitempty"`
	Requests   int    `json:"requests"`
	Detail     string `json:"detail"`
	SHA256     string `json:"body_sha256,omitempty"`
}
type Report struct {
	Version       string   `json:"version"`
	Decision      string   `json:"decision"`
	Target        string   `json:"target"`
	Security      string   `json:"security"`
	Checks        []Item   `json:"checks"`
	TotalRequests int      `json:"total_requests"`
	Pending       []string `json:"pending"`
}

var secRE = regexp.MustCompile(`(?is)Security\s*Level\s*:\s*</?[^>]*>?\s*(low|medium|high|impossible)\b`)
var tokenRE = regexp.MustCompile(`(?is)<input\b[^>]*\bname\s*=\s*['"]user_token['"][^>]*\bvalue\s*=\s*['"]([^'"]+)['"]`)

func validateOrigin(raw, allow string) (string, error) {
	u, e := url.Parse(raw)
	if e != nil || u == nil || u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", errors.New("plain HTTP origin required")
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil || ip.To4() == nil || !(ip.IsPrivate() || ip.IsLoopback()) || u.Hostname() != allow {
		return "", errors.New("exact authorized private IPv4 host required")
	}
	if u.Port() != "" && u.Port() != "80" && u.Port() != "8080" && !ip.IsLoopback() {
		return "", errors.New("private lab port must be 80 or 8080")
	}
	return "http://" + u.Host, nil
}
func newClient(timeout time.Duration) *http.Client {
	j, _ := cookiejar.New(nil)
	return &http.Client{Timeout: timeout, Jar: j, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
func fetch(ctx context.Context, c *http.Client, base, path string, post url.Values) (int, string, string, error) {
	if !strings.HasPrefix(path, "/dvwa/") && !strings.HasPrefix(path, "/mutillidae/") {
		return 0, "", "", errors.New("out of scope path")
	}
	if strings.Contains(path, "..") || strings.Contains(path, "\\") || strings.Contains(path, "%") || strings.Contains(path, "//") {
		return 0, "", "", errors.New("invalid test path")
	}
	method := "GET"
	var body io.Reader
	if post != nil {
		method = "POST"
		body = strings.NewReader(post.Encode())
	}
	req, e := http.NewRequestWithContext(ctx, method, base+path, body)
	if e != nil {
		return 0, "", "", e
	}
	if post != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, e := c.Do(req)
	if e != nil {
		return 0, "", "", e
	}
	defer resp.Body.Close()
	b, e := io.ReadAll(io.LimitReader(resp.Body, 256*1024+1))
	if e != nil {
		return 0, "", "", e
	}
	if len(b) > 256*1024 {
		return 0, "", "", errors.New("response exceeds 256KiB")
	}
	h := sha256.Sum256(b)
	return resp.StatusCode, string(b), hex.EncodeToString(h[:]), nil
}
func token(page string) string {
	m := tokenRE.FindStringSubmatch(page)
	if len(m) > 1 {
		return m[1]
	}
	return ""
}
func securityLevel(page string) string {
	m := secRE.FindStringSubmatch(page)
	if len(m) > 1 {
		return strings.ToLower(m[1])
	}
	return ""
}
func sessionCookie(c *http.Client, base string) (string, error) {
	u, _ := url.Parse(base + "/dvwa/")
	var id, security string
	for _, ck := range c.Jar.Cookies(u) {
		if ck.Name == "PHPSESSID" {
			id = ck.Value
		}
		if ck.Name == "security" {
			security = ck.Value
		}
	}
	if id == "" || security != "low" {
		return "", errors.New("PHPSESSID or low security cookie missing")
	}
	return "PHPSESSID=" + id + "; security=low", nil
}
func run(ctx context.Context, base string, timeout time.Duration, auth, active, mut bool) Report {
	r := Report{Version: "v0.99.48", Decision: "review_required", Target: base, Security: "unverified", Checks: []Item{}, Pending: []string{"R1/R7 endpoint access does not prove vulnerability exploitability or negative controls.", "R2/R3/R4/R8/R9 and full deployment/category acceptance remain open.", "Mentor review and v1scope acceptance remain required."}}
	add := func(area, name, status string, code, req int, detail, hash string) {
		r.Checks = append(r.Checks, Item{area, name, status, code, req, detail, hash})
		r.TotalRequests += req
	}
	if !auth {
		add("R8", "dvwa_authentication", "blocked", 0, 0, "-auth required", "")
		return r
	}
	if !active {
		add("R1-R9", "active_assessment", "blocked", 0, 0, "-active required", "")
		return r
	}
	user, pass := os.Getenv("VULNORA_DVWA_USER"), os.Getenv("VULNORA_DVWA_PASSWORD")
	if user == "" || pass == "" {
		add("R8", "credentials", "blocked", 0, 0, "dedicated DVWA credentials missing", "")
		return r
	}
	c := newClient(timeout)
	st, page, hash, e := fetch(ctx, c, base, "/dvwa/login.php", nil)
	if e != nil || st != 200 || token(page) == "" {
		add("R8", "login_page", "failed", st, 1, "login page or token unavailable", hash)
		return r
	}
	add("R8", "login_page", "passed", st, 1, "CSRF login token observed", hash)
	st, _, hash, e = fetch(ctx, c, base, "/dvwa/login.php", url.Values{"username": {user}, "password": {pass}, "Login": {"Login"}, "user_token": {token(page)}})
	if e != nil || (st != 302 && st != 303) {
		add("R8", "login_post", "failed", st, 1, "CSRF login redirect not observed", hash)
		return r
	}
	add("R8", "login_post", "passed", st, 1, "session-aware login redirect", hash)
	st, page, hash, e = fetch(ctx, c, base, "/dvwa/security.php", nil)
	if e != nil || st != 200 || !strings.Contains(strings.ToLower(page), "logout.php") {
		add("R8", "security_page", "failed", st, 1, "authenticated settings unavailable", hash)
		return r
	}
	add("R8", "security_page", "passed", st, 1, "authenticated settings page", hash)
	secForm := url.Values{"security": {"low"}, "seclev_submit": {"Submit"}}
	if tok := token(page); tok != "" {
		secForm.Set("user_token", tok)
	}
	st, _, hash, e = fetch(ctx, c, base, "/dvwa/security.php", secForm)
	if e != nil || (st != 200 && st != 302 && st != 303) {
		add("R8", "set_low", "failed", st, 1, "security form not accepted", hash)
		return r
	}
	add("R8", "set_low", "passed", st, 1, "low security requested (not yet verified)", hash)
	st, page, hash, e = fetch(ctx, c, base, "/dvwa/security.php", nil)
	if e != nil || st != 200 || securityLevel(page) != "low" {
		add("R8", "verify_low", "failed", st, 1, "effective security level is not verifiably low", hash)
		return r
	}
	add("R8", "verify_low", "passed", st, 1, "effective low level confirmed in authenticated page", hash)
	r.Security = "low"
	cookie, e := sessionCookie(c, base)
	if e != nil {
		add("R8", "session_cookie", "failed", 0, 0, "low-level session not available to existing operators", "")
		return r
	}
	// Existing operators read the cookie from an environment variable; restore it afterwards.
	const env = "VULNORA_V09948_INTERNAL_COOKIE"
	prev, had := os.LookupEnv(env)
	_ = os.Setenv(env, cookie)
	defer func() {
		if had {
			_ = os.Setenv(env, prev)
		} else {
			_ = os.Unsetenv(env)
		}
	}()
	root := base + "/dvwa/"
	sql, se := dvwasql.Run(ctx, dvwasql.Options{Target: root, Security: "low", CookieEnv: env, Authorized: true, Active: true, Timeout: timeout})
	if se != nil {
		add("R6", "dvwa_sql_operator", "failed", 0, 0, "operator rejected assessment: "+se.Error(), "")
	} else {
		state := "review_required"
		if sql.Status == "completed" && sql.SecurityVerifiedBefore && sql.SecurityVerifiedAfter {
			state = "passed_scoped"
		}
		add("R6", "dvwa_sql_operator", state, 0, sql.Requests, sql.Assessment+": "+sql.Reason, "")
	}
	cmd, ce := dvwacmd.Run(ctx, dvwacmd.Options{Target: root, Security: "low", CookieEnv: env, Authorized: true, Active: true, Timeout: timeout})
	if ce != nil {
		add("R5", "dvwa_command_operator", "failed", 0, 0, "operator rejected assessment: "+ce.Error(), "")
	} else {
		state := "review_required"
		if cmd.Status == "completed" && cmd.SecurityVerifiedBefore && cmd.SecurityVerifiedAfter {
			state = "passed_scoped"
		}
		add("R5", "dvwa_command_operator", state, 0, cmd.Requests, cmd.Assessment+": "+cmd.Reason, "")
	}
	st, page, hash, e = fetch(ctx, c, base, "/dvwa/vulnerabilities/fi/?page=include.php", nil)
	state := "observed"
	if e != nil || st != 200 {
		state = "failed"
	}
	_ = page
	add("R1", "dvwa_file_inclusion_page", state, st, 1, "approved built-in include.php page availability only; not LFI confirmation", hash)
	if mut {
		mc := newClient(45 * time.Second)
		st, _, hash, e = fetch(ctx, mc, base, "/mutillidae/index.php?page=document-viewer.php&PathToDocument=robots.txt", nil)
		state = "observed"
		if e != nil || st != 200 {
			state = "failed"
		}
		add("R7", "mutillidae_document_viewer", state, st, 1, "approved document-viewer baseline only; not traversal confirmation", hash)
	}
	return r
}
func main() {
	baseF := flag.String("base", "http://192.168.28.130", "lab HTTP origin")
	allow := flag.String("allow-host", "192.168.28.130", "exact authorized private IPv4 host")
	authorize := flag.Bool("authorize-lab", false, "confirm permission for both apps")
	auth := flag.Bool("auth", false, "DVWA test credentials available")
	active := flag.Bool("active", false, "authorize bounded assessment operators")
	mut := flag.Bool("mutillidae", true, "include one approved Mutillidae R7 baseline")
	timeout := flag.Duration("timeout", 10*time.Second, "DVWA timeout 1s..15s")
	output := flag.String("output", "v09948-real-assessment.json", "private evidence report")
	flag.Parse()
	if !*authorize || *timeout < time.Second || *timeout > 15*time.Second {
		fmt.Fprintln(os.Stderr, "authorization required and timeout must be 1s..15s")
		os.Exit(2)
	}
	base, e := validateOrigin(*baseF, *allow)
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(2)
	}
	r := run(context.Background(), base, *timeout, *auth, *active, *mut)
	b, _ := json.MarshalIndent(r, "", "  ")
	if e = os.WriteFile(*output, append(b, '\n'), 0600); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	for _, ch := range r.Checks {
		fmt.Printf("%s %s: %s (%d requests)\n", ch.Area, ch.Name, ch.Status, ch.Requests)
	}
	fmt.Printf("v0.99.48 real deployment: %s (%d total requests); %s\n", r.Decision, r.TotalRequests, *output)
	for _, ch := range r.Checks {
		if ch.Status == "failed" || ch.Status == "blocked" {
			os.Exit(1)
		}
	}
}
