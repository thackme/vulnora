// Package dvwasql performs a narrowly scoped, controlled DVWA SQL semantic comparison.
// It does not claim exploitation or general SQLi detection.
package dvwasql

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/YOUR_USERNAME/php-assessment/internal/authdiscovery"
)

type Options struct {
	Target     string
	CookieEnv  string
	Security   string
	Authorized bool
	Active     bool
	Timeout    time.Duration
}

type Result struct {
	Target                 string                          `json:"target"`
	Status                 string                          `json:"status"`
	Authentication         string                          `json:"authentication"`
	SecurityLevel          string                          `json:"security_level"`
	SecurityVerifiedBefore bool                            `json:"security_verified_before"`
	SecurityVerifiedAfter  bool                            `json:"security_verified_after"`
	Endpoint               string                          `json:"endpoint"`
	Parameter              string                          `json:"parameter"`
	ControlNames           []string                        `json:"control_names"`
	HTTPStatuses           []int                           `json:"http_statuses"`
	BodySHA256             []string                        `json:"body_sha256"`
	Semantic               *authdiscovery.SemanticEvidence `json:"semantic_evidence,omitempty"`
	Assessment             string                          `json:"assessment"`
	Reason                 string                          `json:"reason"`
	Requests               int                             `json:"requests"`
	Findings               []string                        `json:"findings"`
	Note                   string                          `json:"note"`
}

var privateIdent = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
var securityRe = regexp.MustCompile(`(?is)Security\s*Level\s*:\s*</?[^>]*>?\s*(low|medium|high|impossible)\b`)
var loginRe = regexp.MustCompile(`(?is)<input\b[^>]*name\s*=\s*["'](?:username|password)["']`)
var getFormRe = regexp.MustCompile(`(?is)<form\b[^>]*>.*?</form\s*>`)
var inputRe = regexp.MustCompile(`(?is)<input\b[^>]*>`)
var htmlAttrRe = regexp.MustCompile(`(?i)\b([a-zA-Z_:][a-zA-Z0-9_:.-]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)

func formAttributes(tag string) map[string]string {
	attrs := make(map[string]string)
	for _, m := range htmlAttrRe.FindAllStringSubmatch(tag, -1) {
		value := m[2]
		if value == "" {
			value = m[3]
		}
		if value == "" {
			value = m[4]
		}
		attrs[strings.ToLower(m[1])] = value
	}
	return attrs
}

// hasApprovedIDForm checks the containing form instead of assuming that the
// first input after <form> is named id. It does not accept id fields inside
// POST forms or fields outside the form.
func hasApprovedIDForm(page string) bool {
	for _, block := range getFormRe.FindAllString(page, -1) {
		start := strings.IndexByte(block, '>')
		if start < 0 || !strings.EqualFold(formAttributes(block[:start+1])["method"], "get") {
			continue
		}
		for _, tag := range inputRe.FindAllString(block[start+1:], -1) {
			if formAttributes(tag)["name"] == "id" {
				return true
			}
		}
	}
	return false
}

var recordRe = regexp.MustCompile(`(?is)<pre>\s*ID:\s*[^<]*<br\s*/?>\s*First name:\s*([^<]+)<br\s*/?>`)

func approvedRoot(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u == nil || u.Scheme != "http" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("target must be a plain HTTP URL to a private IPv4 DVWA lab")
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil || ip.To4() == nil || !(ip.IsPrivate() || ip.IsLoopback()) {
		return nil, errors.New("only private or loopback IPv4 lab targets are supported")
	}
	if !strings.HasSuffix(u.Path, "/dvwa/") {
		return nil, errors.New("target must end in /dvwa/ (exact approved DVWA root)")
	}
	if u.Port() != "" && u.Port() != "80" && u.Port() != "8080" && !ip.IsLoopback() {
		return nil, errors.New("private lab supports HTTP ports 80 and 8080 only")
	}
	return u, nil
}

func safeCookie(raw string) error {
	if len(raw) == 0 || len(raw) > 4096 || strings.ContainsAny(raw, "\r\n\x00") {
		return errors.New("invalid or empty session cookie")
	}
	names := map[string]bool{}
	for _, part := range strings.Split(raw, ";") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) != 2 || strings.TrimSpace(kv[0]) == "" || strings.TrimSpace(kv[1]) == "" {
			return errors.New("cookie must use named key=value pairs")
		}
		name := strings.TrimSpace(kv[0])
		if !privateIdent.MatchString(name) || names[name] {
			return errors.New("invalid or repeated cookie name")
		}
		names[name] = true
	}
	if !names["PHPSESSID"] || !names["security"] {
		return errors.New("both PHPSESSID and security cookies required")
	}
	return nil
}

func Run(ctx context.Context, o Options) (Result, error) {
	r := Result{Status: "not_assessed", Authentication: "unverified", Assessment: "not_assessed", ControlNames: []string{"baseline", "truth", "falsity", "missing"}, Findings: []string{}, Note: "Lab-only evidence. No credentials, cookies, request payloads, or response bodies exported. An observed boolean differential is not standalone proof of exploitability."}
	if !o.Authorized || !o.Active {
		return r, errors.New("-authorize-lab and -active are both required")
	}
	root, err := approvedRoot(o.Target)
	if err != nil {
		return r, err
	}
	if o.Security != "low" && o.Security != "high" {
		return r, errors.New("expected security must be low or high")
	}
	if o.CookieEnv == "" {
		o.CookieEnv = "VULNORA_SESSION_COOKIE"
	}
	if !privateIdent.MatchString(o.CookieEnv) {
		return r, errors.New("invalid cookie environment-variable name")
	}
	cookie := os.Getenv(o.CookieEnv)
	if err := safeCookie(cookie); err != nil {
		return r, err
	}
	if o.Timeout == 0 {
		o.Timeout = 5 * time.Second
	}
	if o.Timeout < time.Second || o.Timeout > 15*time.Second {
		return r, errors.New("timeout must be 1s..15s")
	}
	r.Target = root.String()
	r.SecurityLevel = o.Security
	r.Endpoint = root.ResolveReference(&url.URL{Path: "vulnerabilities/sqli/"}).String()
	r.Parameter = "id"
	client := &http.Client{Timeout: o.Timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}
	// Avoid redirects and bound each body. Never return unredacted content.
	request := func(path string, vals url.Values) (string, int, string, error) {
		dest := root.ResolveReference(&url.URL{Path: path})
		dest.RawQuery = vals.Encode()
		req, e := http.NewRequestWithContext(ctx, "GET", dest.String(), nil)
		if e != nil {
			return "", 0, "", e
		}
		req.Header.Set("Cookie", cookie)
		req.Header.Set("Accept", "text/html")
		resp, e := client.Do(req)
		r.Requests++
		if e != nil {
			return "", 0, "", e
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return "", resp.StatusCode, "", fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
		}
		if !strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/html") {
			return "", resp.StatusCode, "", errors.New("expected HTML content type")
		}
		b, e := io.ReadAll(io.LimitReader(resp.Body, 256*1024+1))
		if e != nil {
			return "", resp.StatusCode, "", e
		}
		if len(b) > 256*1024 {
			return "", resp.StatusCode, "", errors.New("HTML response exceeds size limit")
		}
		body := string(b)
		if loginRe.MatchString(body) {
			return "", resp.StatusCode, "", errors.New("login form returned; session not authenticated")
		}
		h := sha256.Sum256(b)
		return body, resp.StatusCode, hex.EncodeToString(h[:]), nil
	}
	securityCheck := func() (bool, error) {
		page, _, _, e := request("security.php", nil)
		if e != nil {
			return false, e
		}
		if !strings.Contains(strings.ToLower(page), "logout.php") {
			return false, errors.New("authenticated logout link absent from settings page")
		}
		m := securityRe.FindStringSubmatch(page)
		if len(m) < 2 {
			return false, errors.New("effective DVWA security level not readable")
		}
		if !strings.EqualFold(m[1], o.Security) {
			return false, fmt.Errorf("effective DVWA security does not match expected %s", o.Security)
		}
		return true, nil
	}
	ok, e := securityCheck()
	if e != nil {
		r.Reason = "session or security preflight failed: " + e.Error()
		return r, nil
	}
	r.Authentication = "authenticated_verified"
	r.SecurityVerifiedBefore = ok
	page, _, _, e := request("vulnerabilities/sqli/", nil)
	if e != nil {
		r.Reason = "SQL page preflight failed: " + e.Error()
		return r, nil
	}
	if !hasApprovedIDForm(page) {
		r.Reason = "approved GET id form missing; no control requests sent"
		return r, nil
	}
	r.Assessment = "inconclusive"
	// Same fixed, reviewable quoted boolean strategy used in the user's manual DVWA exercise.
	inputs := []string{"1", "1' AND '1'='1", "1' AND '1'='2", "99999"}
	bodies := make([]string, 0, 4)
	for _, input := range inputs {
		form := url.Values{"id": {input}, "Submit": {"Submit"}}
		body, status, hash, e := request("vulnerabilities/sqli/", form)
		if e != nil {
			r.Reason = "SQL control invalid: " + e.Error()
			return r, nil
		}
		r.HTTPStatuses = append(r.HTTPStatuses, status)
		r.BodySHA256 = append(r.BodySHA256, hash)
		bodies = append(bodies, body)
	}
	ok, e = securityCheck()
	if e != nil {
		r.Reason = "security postflight failed: " + e.Error()
		return r, nil
	}
	r.SecurityVerifiedAfter = ok
	evidence, e := authdiscovery.EvaluateSemanticRecords(bodies, recordRe.String())
	if e != nil {
		r.Reason = "semantic extraction failed: " + e.Error()
		return r, nil
	}
	r.Semantic = &evidence
	r.Status = "completed"
	if evidence.ControlRelationshipVerified {
		r.Assessment = "observed"
		r.Reason = "known/true and missing/false semantic records match; consistent with a boolean SQLi response differential, not confirmed exploitation"
	} else {
		r.Assessment = "not_demonstrated"
		r.Reason = "the four controls did not establish the boolean relationship; no vulnerability claim"
	}
	return r, nil
}
