package dwar8

// DVWA-only bounded R8 checks. Response bodies and session cookies are used
// in memory only. The weak_id cookie is an auxiliary training cookie; it is
// not PHPSESSID and does not demonstrate authentication session hijacking.
import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const WeakMaxRequests = 6
const AuthorizationMaxRequests = 6

var envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
var levelPattern = regexp.MustCompile(`(?is)Security\s*Level\s*:\s*</?[^>]*>?\s*(low|medium|high|impossible)\b`)
var usernamePattern = regexp.MustCompile(`(?is)Username\s*:\s*</?[^>]*>?\s*([A-Za-z0-9_-]{1,64})\b`)
var loginPattern = regexp.MustCompile(`(?is)<input\b[^>]*name\s*=\s*["'](?:username|password)["']`)

// Config limits the verifier to an explicitly approved private DVWA root.
type Config struct {
	Target     string
	CookieEnv  string
	Authorized bool
	Active     bool
	Timeout    time.Duration
}

type Result struct {
	Status                 string `json:"status"`
	Outcome                string `json:"outcome"`
	Reason                 string `json:"reason"`
	Endpoint               string `json:"endpoint"`
	Requests               int    `json:"requests"`
	PostRequests           int    `json:"post_requests"`
	AuthenticatedBefore    bool   `json:"authenticated_before"`
	AuthenticatedAfter     bool   `json:"authenticated_after"`
	SecurityVerifiedBefore bool   `json:"security_verified_before"`
	SecurityVerifiedAfter  bool   `json:"security_verified_after"`
	Confirmed              bool   `json:"confirmed"`
	// Never export PHPSESSID, dvwaSession values, username or response bodies.
}

func approvedRoot(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u == nil || u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "/dvwa/" || u.Hostname() == "" {
		return nil, errors.New("exact private HTTP /dvwa/ root required")
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil || ip.To4() == nil || !(ip.IsPrivate() || ip.IsLoopback()) {
		return nil, errors.New("private IPv4 laboratory root required")
	}
	if p := u.Port(); p != "" && p != "80" && p != "8080" && !ip.IsLoopback() {
		return nil, errors.New("only ports 80 or 8080 on private IPv4 labs")
	}
	return u, nil
}

func cookieValues(raw string) (map[string]string, error) {
	if raw == "" || len(raw) > 4096 || strings.ContainsAny(raw, "\r\n\x00") {
		return nil, errors.New("invalid session cookie")
	}
	vals := map[string]string{}
	for _, part := range strings.Split(raw, ";") {
		pair := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(pair) != 2 || !envName.MatchString(pair[0]) || pair[1] == "" {
			return nil, errors.New("invalid cookie component")
		}
		if _, found := vals[pair[0]]; found {
			return nil, errors.New("duplicate cookie component")
		}
		vals[pair[0]] = strings.TrimSpace(pair[1])
	}
	if vals["PHPSESSID"] == "" || vals["security"] != "low" {
		return nil, errors.New("authenticated DVWA security=low cookies required")
	}
	return vals, nil
}

func serializeCookie(vals map[string]string, level string) string {
	// Preserve original session identifier; override only the DVWA lab's
	// intentionally client-controlled security selector in a read-only GET.
	parts := []string{"PHPSESSID=" + vals["PHPSESSID"], "security=" + level}
	return strings.Join(parts, "; ")
}

type boundedClient struct {
	root   *url.URL
	client *http.Client
	cookie string
	used   int
	max    int
}

func newClient(cfg Config, max int) (*boundedClient, error) {
	if !cfg.Authorized || !cfg.Active {
		return nil, errors.New("-authorize-lab and -active required")
	}
	root, err := approvedRoot(cfg.Target)
	if err != nil {
		return nil, err
	}
	if !envName.MatchString(cfg.CookieEnv) {
		return nil, errors.New("valid cookie environment variable required")
	}
	raw := os.Getenv(cfg.CookieEnv)
	_, err = cookieValues(raw)
	if err != nil {
		return nil, err
	}
	if cfg.Timeout < time.Second || cfg.Timeout > 15*time.Second {
		return nil, errors.New("timeout must be 1s..15s")
	}
	return &boundedClient{root: root, cookie: raw, max: max, client: &http.Client{
		Timeout:       cfg.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport:     &http.Transport{Proxy: nil, DisableKeepAlives: true},
	}}, nil
}

func (b *boundedClient) do(ctx context.Context, path, method, cookie string) (string, *http.Response, error) {
	if b.used >= b.max {
		return "", nil, errors.New("R8 HTTP request budget exceeded")
	}
	if path != "security.php" && path != "vulnerabilities/weak_id/" && path != "vulnerabilities/authbypass/" && path != "vulnerabilities/authbypass/get_user_data.php" {
		return "", nil, errors.New("endpoint not approved for R8")
	}
	if method != "GET" && (method != "POST" || path != "vulnerabilities/weak_id/") {
		return "", nil, errors.New("unapproved HTTP method")
	}
	dest := b.root.ResolveReference(&url.URL{Path: path})
	var body io.Reader
	if method == "POST" {
		body = strings.NewReader("")
	}
	req, err := http.NewRequestWithContext(ctx, method, dest.String(), body)
	if err != nil {
		return "", nil, err
	}
	req.Header.Set("Cookie", cookie)
	req.Header.Set("Accept", "text/html,application/json")
	if method == "POST" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, err := b.client.Do(req)
	b.used++
	if err != nil {
		return "", nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", resp, fmt.Errorf("unexpected HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024+1))
	if err != nil {
		return "", resp, err
	}
	if len(data) > 256*1024 {
		return "", resp, errors.New("response exceeds 256KiB")
	}
	if loginPattern.Match(data) {
		return "", resp, errors.New("login form returned")
	}
	return string(data), resp, nil
}

func verifySecurity(page, level string) (string, bool) {
	if !strings.Contains(strings.ToLower(page), "logout.php") {
		return "", false
	}
	l := levelPattern.FindStringSubmatch(page)
	u := usernamePattern.FindStringSubmatch(page)
	if len(l) < 2 || !strings.EqualFold(l[1], level) || len(u) < 2 || strings.EqualFold(u[1], "unknown") {
		return "", false
	}
	return u[1], true
}

// RunWeakID uses GET security, GET form, 3 POSTs and GET security. The
// non-authentication dvwaSession cookie is verified as consecutive integers.
func RunWeakID(ctx context.Context, cfg Config) (Result, error) {
	r := Result{Status: "not_assessed", Outcome: "not_assessed", Endpoint: cfg.Target + "vulnerabilities/weak_id/"}
	b, err := newClient(cfg, WeakMaxRequests)
	if err != nil {
		return r, err
	}
	r.Endpoint = b.root.String() + "vulnerabilities/weak_id/"
	update := func() { r.Requests = b.used }
	page, _, err := b.do(ctx, "security.php", "GET", b.cookie)
	update()
	if err != nil {
		r.Reason = "DVWA low session preflight failed"
		return r, nil
	}
	before, ok := verifySecurity(page, "low")
	if !ok {
		r.Reason = "DVWA authenticated low security preflight not established"
		return r, nil
	}
	r.SecurityVerifiedBefore = true
	r.AuthenticatedBefore = true
	page, resp, err := b.do(ctx, "vulnerabilities/weak_id/", "GET", b.cookie)
	update()
	if err != nil || resp == nil || !strings.Contains(strings.ToLower(page), "weak session ids") || !strings.Contains(strings.ToLower(page), `<form method="post">`) {
		r.Status = "inconclusive"
		r.Outcome = "inconclusive"
		r.Reason = "DVWA weak_id generator form missing"
		return r, nil
	}
	for _, c := range resp.Cookies() {
		if strings.EqualFold(c.Name, "dvwaSession") {
			r.Status = "inconclusive"
			r.Outcome = "inconclusive"
			r.Reason = "baseline GET unexpectedly set dvwaSession"
			return r, nil
		}
	}
	r.Status = "inconclusive"
	r.Outcome = "inconclusive"
	values := [3]uint64{}
	for i := 0; i < 3; i++ {
		_, res, e := b.do(ctx, "vulnerabilities/weak_id/", "POST", b.cookie)
		update()
		r.PostRequests++
		if e != nil || res == nil {
			r.Reason = "fixed weak_id generator request unavailable"
			return r, nil
		}
		found := false
		for _, c := range res.Cookies() {
			if !strings.EqualFold(c.Name, "dvwaSession") {
				continue
			}
			if len(c.Value) == 0 || len(c.Value) > 18 {
				r.Reason = "dvwaSession format not eligible for sequential verification"
				return r, nil
			}
			n, e := strconv.ParseUint(c.Value, 10, 64)
			if e != nil {
				r.Reason = "dvwaSession is not a decimal sequence"
				return r, nil
			}
			if found {
				r.Reason = "duplicate dvwaSession set-cookie"
				return r, nil
			}
			values[i] = n
			found = true
		}
		if !found {
			r.Reason = "dvwaSession Set-Cookie not received"
			return r, nil
		}
	}
	after, _, err := b.do(ctx, "security.php", "GET", b.cookie)
	update()
	if err != nil {
		r.Reason = "DVWA postflight unavailable"
		return r, nil
	}
	afterUser, ok := verifySecurity(after, "low")
	if !ok || afterUser != before {
		r.Reason = "session identity or low security level changed"
		return r, nil
	}
	r.SecurityVerifiedAfter = true
	r.AuthenticatedAfter = true
	r.Status = "completed"
	if values[0] > 0 && values[0] < ^uint64(0)-2 && values[1] == values[0]+1 && values[2] == values[1]+1 {
		r.Confirmed = true
		r.Outcome = "predictable_demo_cookie_sequence_verified"
		r.Reason = "three fixed generator POSTs emitted successive integer dvwaSession cookie values under the same authenticated Low-level DVWA session; PHPSESSID was not assessed"
	} else {
		r.Outcome = "not_demonstrated"
		r.Reason = "three generator controls did not yield a consecutive integer cookie sequence"
	}
	return r, nil
}

// RunAuthorization uses an explicitly supplied independent non-admin session.
// It compares the same read-only user-list endpoint under Low and High, with
// identity confirmed both times. No update/change-user endpoint is contacted.
func RunAuthorization(ctx context.Context, cfg Config) (Result, error) {
	r := Result{Status: "not_assessed", Outcome: "not_assessed", Endpoint: cfg.Target + "vulnerabilities/authbypass/get_user_data.php"}
	b, err := newClient(cfg, AuthorizationMaxRequests)
	if err != nil {
		return r, err
	}
	r.Endpoint = b.root.String() + "vulnerabilities/authbypass/get_user_data.php"
	update := func() { r.Requests = b.used }
	vals, _ := cookieValues(b.cookie)
	lowCookie := serializeCookie(vals, "low")
	highCookie := serializeCookie(vals, "high")
	security, _, err := b.do(ctx, "security.php", "GET", lowCookie)
	update()
	if err != nil {
		r.Reason = "non-admin DVWA preflight request failed"
		return r, nil
	}
	who, ok := verifySecurity(security, "low")
	if !ok || strings.EqualFold(who, "admin") {
		r.Reason = "independent authenticated non-admin identity not established"
		return r, nil
	}
	r.SecurityVerifiedBefore = true
	r.AuthenticatedBefore = true
	page, _, err := b.do(ctx, "vulnerabilities/authbypass/", "GET", lowCookie)
	update()
	if err != nil || !(strings.Contains(page, `id="user_table"`) || strings.Contains(page, "id='user_table'")) || !strings.Contains(strings.ToLower(page), "only be accessible by the admin user") {
		r.Status = "inconclusive"
		r.Outcome = "inconclusive"
		r.Reason = "admin-only module intent or page not established"
		return r, nil
	}
	r.Status = "inconclusive"
	r.Outcome = "inconclusive"
	data, resp, err := b.do(ctx, "vulnerabilities/authbypass/get_user_data.php", "GET", lowCookie)
	update()
	if err != nil || resp == nil {
		r.Reason = "non-admin read-only user-list check unavailable"
		return r, nil
	}
	// Structural existence only; no names, IDs, data or response content exported.
	// DVWA does not set an application/json header on this endpoint.
	// Validate the complete JSON structure instead of relying on MIME type.
	var rows []struct {
		ID    json.RawMessage `json:"user_id"`
		First string          `json:"first_name"`
		Last  string          `json:"surname"`
	}
	if json.Unmarshal([]byte(data), &rows) != nil || len(rows) == 0 || len(rows) > 100 || len(rows[0].ID) == 0 {
		r.Reason = "non-admin user-list JSON lacked expected structure"
		return r, nil
	}
	highPage, _, err := b.do(ctx, "security.php", "GET", highCookie)
	update()
	if err != nil {
		r.Reason = "high-security comparison preflight failed"
		return r, nil
	}
	highUser, ok := verifySecurity(highPage, "high")
	if !ok || highUser != who {
		r.Reason = "same non-admin identity not verified at High security"
		return r, nil
	}
	denied, highResp, err := b.do(ctx, "vulnerabilities/authbypass/get_user_data.php", "GET", highCookie)
	update()
	if err != nil || highResp == nil {
		r.Reason = "read-only High security denial control unavailable"
		return r, nil
	}
	var deny struct {
		Result string `json:"result"`
		Error  string `json:"error"`
	}
	if json.Unmarshal([]byte(denied), &deny) != nil || deny.Result != "fail" || deny.Error != "Access denied" {
		r.Reason = "High security endpoint did not produce expected access-denied negative control"
		return r, nil
	}
	last, _, err := b.do(ctx, "security.php", "GET", lowCookie)
	update()
	if err != nil {
		r.Reason = "low-security postflight failed"
		return r, nil
	}
	lastUser, ok := verifySecurity(last, "low")
	if !ok || lastUser != who {
		r.Reason = "non-admin identity changed in postflight"
		return r, nil
	}
	r.SecurityVerifiedAfter = true
	r.AuthenticatedAfter = true
	r.Status = "completed"
	r.Outcome = "nonadmin_admin_only_user_listing_verified"
	r.Confirmed = true
	r.Reason = "authenticated non-admin could read structured user-list data at DVWA Low while the same identity was denied at High; no user data exported and no update attempted"
	return r, nil
}
