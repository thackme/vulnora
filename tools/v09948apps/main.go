// v09948apps: bounded, localhost-only PHP application control evidence.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

type Check struct {
	ID       string `json:"id"`
	Area     string `json:"area"`
	Status   string `json:"status"`
	Requests int    `json:"requests"`
	Detail   string `json:"detail"`
}
type Report struct {
	SchemaVersion  int      `json:"schema_version"`
	Decision       string   `json:"decision"`
	Target         string   `json:"target"`
	SourceKind     string   `json:"source_kind"`
	Authorized     bool     `json:"authorized"`
	Checks         []Check  `json:"checks"`
	Requests       int      `json:"requests"`
	EvidenceSHA256 string   `json:"evidence_sha256"`
	Pending        []string `json:"pending"`
}
type response struct {
	code     int
	body     string
	location string
}

var tokenRE = regexp.MustCompile(`name="csrf_token" value="([a-f0-9]{32})"`)

func baseURL(raw string) (string, error) {
	u, e := url.Parse(raw)
	if e != nil {
		return "", e
	}
	if u.Scheme != "http" || u.Hostname() != "127.0.0.1" || u.Port() != "18102" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", errors.New("only http://127.0.0.1:18102 is authorized for this fixture")
	}
	return "http://127.0.0.1:18102", nil
}
func client() (*http.Client, error) {
	jar, e := cookiejar.New(nil)
	if e != nil {
		return nil, e
	}
	return &http.Client{Timeout: 5 * time.Second, Jar: jar, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}
func do(ctx context.Context, c *http.Client, base, method, path string, data url.Values) (response, error) {
	var body io.Reader
	if data != nil {
		body = strings.NewReader(data.Encode())
	}
	req, e := http.NewRequestWithContext(ctx, method, base+path, body)
	if e != nil {
		return response{}, e
	}
	if data != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	res, e := c.Do(req)
	if e != nil {
		return response{}, e
	}
	defer res.Body.Close()
	buf, e := io.ReadAll(io.LimitReader(res.Body, 8193))
	if e != nil {
		return response{}, e
	}
	if len(buf) > 8192 {
		return response{}, errors.New("response exceeds 8192 bytes")
	}
	return response{code: res.StatusCode, body: string(buf), location: res.Header.Get("Location")}, nil
}
func run(ctx context.Context, raw string, authorized bool) (Report, error) {
	r := Report{SchemaVersion: 1, Decision: "review_required", SourceKind: "controlled_local_php_application", Authorized: authorized, Pending: []string{"R1-R9 acceptance requires category-specific operator review, including R2 native and CGI applicability", "This localhost PHP built-in-server fixture is not an independent real-world application or proof of production exploitability", "FPM/CGI runtime compatibility is assessed separately by v09948verify; application auth/POST is assessed here", "Mentor and v1scope signoff remain pending"}}
	base, e := baseURL(raw)
	if e != nil {
		return r, e
	}
	r.Target = base
	if !authorized {
		return r, errors.New("pass -authorize-lab to consent to local fixture requests")
	}
	c, e := client()
	if e != nil {
		return r, e
	}
	trace := bytes.Buffer{}
	add := func(id, area, detail string, pass bool, count int) {
		status := "failed"
		if pass {
			status = "passed"
		}
		r.Checks = append(r.Checks, Check{id, area, status, count, detail})
	}
	request := func(method, path string, data url.Values) (response, error) {
		if r.Requests >= 20 {
			return response{}, errors.New("request budget of 20 exhausted")
		}
		v, e := do(ctx, c, base, method, path, data)
		if e != nil {
			return v, e
		}
		r.Requests++
		fmt.Fprintf(&trace, "%s %s %d %x\n", method, strings.Split(path, "?")[0], v.code, sha256.Sum256([]byte(v.body)))
		return v, nil
	}
	check := func(id, area, detail, method, path string, data url.Values, expectedCode int, marker string) error {
		v, e := request(method, path, data)
		if e != nil {
			return fmt.Errorf("%s: %w", id, e)
		}
		add(id, area, detail, v.code == expectedCode && strings.Contains(v.body, marker), 1)
		return nil
	}
	if e = check("r1_positive_canary", "R1", "Local file inclusion canary appears for controlled page name", "GET", "/fi/?page=canary.txt", nil, 200, "VULNORA_CANARY_SAFE_2026_ABC"); e != nil {
		return r, e
	}
	if e = check("r1_negative_allowlist", "R1", "Allowlisted page identifiers reject unapproved value", "GET", "/fi-secure/?page=canary.txt", nil, 400, "Invalid page identifier"); e != nil {
		return r, e
	}
	if e = check("r5_positive_shell", "R5", "Fixed harmless command marker on intentionally vulnerable lab", "GET", "/command-vulnerable.php?input=VULNORA_CMD_BASE%20%26%26%20echo%20VULNORA_CMD_EXEC_2026", nil, 200, "VULNORA_CMD_EXEC_2026"); e != nil {
		return r, e
	}
	if e = check("r5_negative_literal", "R5", "Secure comparator returns command text without executing the second echo", "GET", "/command-secure.php?input=VULNORA_CMD_BASE%20%26%26%20echo%20VULNORA_CMD_EXEC_2026", nil, 200, "VULNORA_CMD_BASE && echo VULNORA_CMD_EXEC_2026"); e != nil {
		return r, e
	}
	// SQL fixture requires pdo_sqlite. A missing extension is explicit, never silently passed.
	sql, e := request("GET", "/sql-vulnerable.php?item=1%20AND%201%3D1", nil)
	if e != nil {
		return r, e
	}
	if sql.code == 503 && strings.Contains(sql.body, "pdo_sqlite") {
		r.Checks = append(r.Checks, Check{"r6_boolean_positive", "R6", "not_run_missing_dependency", 1, "pdo_sqlite unavailable in this PHP runtime"})
	} else {
		add("r6_boolean_positive", "R6", "Read-only, in-memory SQL truthy control", sql.code == 200 && strings.Contains(sql.body, "VULNORA_SQL_ROW_LAB"), 1)
	}
	sql2, e := request("GET", "/sql-vulnerable.php?item=1%20AND%201%3D2", nil)
	if e != nil {
		return r, e
	}
	if sql2.code == 503 && strings.Contains(sql2.body, "pdo_sqlite") {
		r.Checks = append(r.Checks, Check{"r6_boolean_negative", "R6", "not_run_missing_dependency", 1, "pdo_sqlite unavailable in this PHP runtime"})
	} else {
		add("r6_boolean_negative", "R6", "Read-only, in-memory SQL falsy control", sql2.code == 200 && strings.Contains(sql2.body, "VULNORA_SQL_NO_ROW"), 1)
	}
	if e = check("r7_negative_traversal", "R7", "Secure traversal comparator rejects parent-path alias", "GET", "/traversal-secure.php?file=..%2Fcanary.txt", nil, 400, "Invalid fixture identifier"); e != nil {
		return r, e
	}
	// Session auth has an unauthenticated denial, failed credentials, successful login and cookie-authenticated GET.
	unauth, e := request("GET", "/auth-session/protected.php", nil)
	if e != nil {
		return r, e
	}
	add("r8_unauthenticated_denied", "R8", "Protected content redirects unauthenticated client", unauth.code == 302 && strings.Contains(unauth.location, "login.php") && !strings.Contains(unauth.body, "VULNORA_AUTHENTICATED_LAB_MARKER"), 1)
	failed, e := request("POST", "/auth-session/login.php", url.Values{"username": {"wrong"}, "password": {"wrong"}, "Login": {"Login"}})
	if e != nil {
		return r, e
	}
	add("r8_bad_login_rejected", "R8", "Invalid credentials rejected with HTTP 403", failed.code == 403, 1)
	good, e := request("POST", "/auth-session/login.php", url.Values{"username": {"vulnora-lab"}, "password": {"vulnora-lab-pass"}, "Login": {"Login"}})
	if e != nil {
		return r, e
	}
	add("r8_lab_login", "R8", "Controlled fixture login creates an authenticated session", good.code == 302 && strings.Contains(good.location, "protected.php"), 1)
	protected, e := request("GET", "/auth-session/protected.php", nil)
	if e != nil {
		return r, e
	}
	add("r8_authenticated_access", "R8", "Cookie-aware client accesses protected marker", protected.code == 200 && strings.Contains(protected.body, "VULNORA_AUTHENTICATED_LAB_MARKER"), 1)
	// Separate CSRF-protected application flow; session jar preserves the token association.
	page, e := request("GET", "/verification/portable-post/", nil)
	if e != nil {
		return r, e
	}
	token := tokenRE.FindStringSubmatch(page.body)
	hasToken := page.code == 200 && len(token) == 2
	add("post_csrf_form", "R8", "Form supplies a dynamically generated session-bound CSRF token", hasToken, 1)
	invalid, e := request("POST", "/verification/portable-post/submit.php", url.Values{"message": {"VULNORA_POST_BASE"}, "csrf_token": {"00000000000000000000000000000000"}})
	if e != nil {
		return r, e
	}
	add("post_csrf_reject", "R8", "Invalid CSRF token rejected", invalid.code == 403 && strings.Contains(invalid.body, "CSRF token rejected"), 1)
	if hasToken {
		valid, e := request("POST", "/verification/portable-post/submit.php", url.Values{"message": {"VULNORA_POST_MARKER_2026"}, "csrf_token": {token[1]}})
		if e != nil {
			return r, e
		}
		add("post_csrf_valid", "R8", "Session-bound POST token accepted", valid.code == 200 && strings.Contains(valid.body, "Accepted demonstration: VULNORA_POST_MARKER_2026"), 1)
	} else {
		r.Checks = append(r.Checks, Check{"post_csrf_valid", "R8", "blocked_by_missing_token", 0, "Cannot send valid-token control without extracted session token"})
	}
	hash := sha256.Sum256(trace.Bytes())
	r.EvidenceSHA256 = hex.EncodeToString(hash[:])
	return r, nil
}
func main() {
	base := flag.String("base", "http://127.0.0.1:18102", "exact local fixture base")
	authorized := flag.Bool("authorize-lab", false, "authorize only localhost fixture requests")
	out := flag.String("output", "v09948-app-controls.json", "output report")
	flag.Parse()
	r, e := run(context.Background(), *base, *authorized)
	if e != nil {
		fmt.Fprintln(os.Stderr, "application controls rejected:", e)
		os.Exit(1)
	}
	b, e := json.MarshalIndent(r, "", "  ")
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	if e = os.WriteFile(*out, append(b, '\n'), 0600); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	passed, failed, skipped := 0, 0, 0
	for _, c := range r.Checks {
		switch c.Status {
		case "passed":
			passed++
		case "failed":
			failed++
		default:
			skipped++
		}
	}
	fmt.Printf("v0.99.48 application controls: %s (%d passed, %d failed, %d unavailable; %d HTTP requests); %s\n", r.Decision, passed, failed, skipped, r.Requests, *out)
	if failed > 0 || skipped > 0 {
		os.Exit(1)
	}
}
