// Package dvwaxss performs lab-only reflected HTML injection checks on DVWA.
// A server-side reflection is never labeled browser-confirmed XSS.
package dvwaxss

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

type Options struct {
	Target, Security, CookieEnv string
	Authorized, Active          bool
	Timeout                     time.Duration
}
type Probe struct {
	Name                   string `json:"name"`
	HTTPStatus             int    `json:"http_status"`
	SHA256                 string `json:"body_sha256"`
	RawMarkupReflected     bool   `json:"raw_markup_reflected"`
	EncodedMarkupReflected bool   `json:"encoded_markup_reflected"`
}
type Finding struct {
	Category       string `json:"category"`
	Status         string `json:"status"`
	Endpoint       string `json:"affected_endpoint"`
	Parameter      string `json:"parameter"`
	Severity       string `json:"severity"`
	Evidence       string `json:"evidence"`
	Exploitability string `json:"exploitability"`
	Limitations    string `json:"limitations"`
	Remediation    string `json:"remediation"`
}
type Result struct {
	Target                   string    `json:"target"`
	Status                   string    `json:"status"`
	Authentication           string    `json:"authentication"`
	SecurityLevel            string    `json:"security_level"`
	SecurityVerifiedBefore   bool      `json:"security_verified_before"`
	SecurityVerifiedAfter    bool      `json:"security_verified_after"`
	Endpoint                 string    `json:"endpoint"`
	Parameter                string    `json:"parameter"`
	Probes                   []Probe   `json:"probes"`
	Assessment               string    `json:"assessment"`
	ExploitabilityAssessment string    `json:"exploitability_assessment"`
	Reason                   string    `json:"reason"`
	Requests                 int       `json:"requests"`
	MaxRequests              int       `json:"max_requests"`
	Findings                 []Finding `json:"findings"`
	Note                     string    `json:"note"`
}

var nameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
var secRE = regexp.MustCompile(`(?is)Security\s*Level\s*:\s*</?[^>]*>?\s*(low|medium|high|impossible)\b`)
var loginRE = regexp.MustCompile(`(?is)<input\b[^>]*name\s*=\s*["'](?:username|password)["']`)
var formRE = regexp.MustCompile(`(?is)<form\b[^>]*method\s*=\s*["']GET["'][^>]*>.*?<input\b[^>]*name\s*=\s*["']name["']`)

func validate(o Options) (*url.URL, string, time.Duration, error) {
	if !o.Authorized || !o.Active {
		return nil, "", 0, errors.New("-authorize-lab and -active required")
	}
	u, e := url.Parse(o.Target)
	if e != nil || u == nil || u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || !strings.HasSuffix(u.Path, "/dvwa/") {
		return nil, "", 0, errors.New("requires plain HTTP private IPv4 root ending /dvwa/")
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil || ip.To4() == nil || !(ip.IsLoopback() || ip.IsPrivate()) {
		return nil, "", 0, errors.New("private IPv4 or loopback only")
	}
	if u.Port() != "" && u.Port() != "80" && u.Port() != "8080" && !ip.IsLoopback() {
		return nil, "", 0, errors.New("only port 80 or 8080 on private lab networks")
	}
	if o.Security != "low" && o.Security != "high" {
		return nil, "", 0, errors.New("expected-security must be low or high")
	}
	if o.CookieEnv == "" {
		o.CookieEnv = "VULNORA_SESSION_COOKIE"
	}
	if !nameRE.MatchString(o.CookieEnv) {
		return nil, "", 0, errors.New("invalid cookie env variable")
	}
	cookie := os.Getenv(o.CookieEnv)
	if cookie == "" || len(cookie) > 4096 || strings.ContainsAny(cookie, "\r\n\x00") {
		return nil, "", 0, errors.New("invalid session cookie")
	}
	values := map[string]string{}
	for _, part := range strings.Split(cookie, ";") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) != 2 || !nameRE.MatchString(kv[0]) || kv[1] == "" || values[kv[0]] != "" {
			return nil, "", 0, errors.New("malformed session cookies")
		}
		values[kv[0]] = kv[1]
	}
	if values["PHPSESSID"] == "" || values["security"] != o.Security {
		return nil, "", 0, errors.New("PHPSESSID required and security cookie must match expected-security")
	}
	timeout := o.Timeout
	if timeout == 0 {
		timeout = 5 * time.Second
	}
	if timeout < time.Second || timeout > 15*time.Second {
		return nil, "", 0, errors.New("timeout must be 1s..15s")
	}
	return u, cookie, timeout, nil
}
func Run(ctx context.Context, o Options) (Result, error) {
	r := Result{Status: "not_assessed", Authentication: "unverified", Assessment: "not_assessed", ExploitabilityAssessment: "not_assessed", MaxRequests: 7, Probes: []Probe{}, Findings: []Finding{}, Note: "Authorized DVWA lab only. Raw reflected HTML is not proof of JavaScript execution. No cookies, input payloads, or response bodies are exported."}
	root, cookie, timeout, e := validate(o)
	if e != nil {
		return r, e
	}
	r.Target = root.String()
	r.SecurityLevel = o.Security
	r.Parameter = "name"
	r.Endpoint = root.ResolveReference(&url.URL{Path: "vulnerabilities/xss_r/"}).String()
	tokenBytes := make([]byte, 8)
	if _, e = rand.Read(tokenBytes); e != nil {
		return r, e
	}
	token := hex.EncodeToString(tokenBytes)
	client := &http.Client{Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}
	request := func(path string, params url.Values) (string, int, string, error) {
		if r.Requests >= r.MaxRequests {
			return "", 0, "", errors.New("request budget exhausted")
		}
		dest := root.ResolveReference(&url.URL{Path: path})
		dest.RawQuery = params.Encode()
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
			return "", resp.StatusCode, "", errors.New("non-HTML response")
		}
		b, e := io.ReadAll(io.LimitReader(resp.Body, 256*1024+1))
		if e != nil {
			return "", 0, "", e
		}
		if len(b) > 256*1024 {
			return "", 0, "", errors.New("oversized response")
		}
		body := string(b)
		if loginRE.MatchString(body) {
			return "", resp.StatusCode, "", errors.New("login page returned; session unverified")
		}
		sum := sha256.Sum256(b)
		return body, resp.StatusCode, hex.EncodeToString(sum[:]), nil
	}
	security := func() error {
		body, _, _, e := request("security.php", nil)
		if e != nil {
			return e
		}
		if !strings.Contains(strings.ToLower(body), "logout.php") {
			return errors.New("authenticated logout link missing")
		}
		m := secRE.FindStringSubmatch(body)
		if len(m) < 2 || m[1] != o.Security {
			return errors.New("effective security level mismatch or missing")
		}
		return nil
	}
	if e = security(); e != nil {
		r.Reason = "security preflight: " + e.Error()
		return r, nil
	}
	r.SecurityVerifiedBefore = true
	r.Authentication = "authenticated_verified"
	page, _, _, e := request("vulnerabilities/xss_r/", nil)
	if e != nil {
		r.Reason = "XSS page preflight: " + e.Error()
		return r, nil
	}
	if !formRE.MatchString(page) {
		r.Reason = "approved GET name input not found"
		return r, nil
	}
	r.Assessment = "inconclusive"
	// Baseline and repeat only contain inert text. Probes inject markup without script or event handlers.
	inputs := []struct{ name, value, raw string }{
		{"baseline", "VULNORA_TEXT_" + token, ""},
		{"markup_b", `<b data-vulnora-probe="` + token + `">` + token + `</b>`, ""},
		{"markup_i", `<i data-vulnora-probe="` + token + `">` + token + `</i>`, ""},
		{"baseline_repeat", "VULNORA_TEXT_" + token, ""},
	}
	candidates := make([]bool, 0, 2)
	baselineOK := true
	for _, item := range inputs {
		body, status, hash, e := request("vulnerabilities/xss_r/", url.Values{"name": {item.value}})
		if e != nil {
			r.Reason = "probe error: " + e.Error()
			return r, nil
		}
		p := Probe{Name: item.name, HTTPStatus: status, SHA256: hash}
		if strings.HasPrefix(item.name, "markup_") {
			p.RawMarkupReflected = strings.Contains(body, item.value)
			p.EncodedMarkupReflected = strings.Contains(body, html.EscapeString(item.value))
			candidates = append(candidates, p.RawMarkupReflected)
		} else if !strings.Contains(body, item.value) {
			baselineOK = false
		}
		r.Probes = append(r.Probes, p)
	}
	if e = security(); e != nil {
		r.Reason = "security postflight: " + e.Error()
		return r, nil
	}
	r.SecurityVerifiedAfter = true
	if !baselineOK {
		r.Reason = "baseline token missing; no reliable reflection conclusion"
		return r, nil
	}
	r.Status = "completed"
	if len(candidates) == 2 && candidates[0] && candidates[1] {
		r.Assessment = "raw_html_reflection_observed"
		r.ExploitabilityAssessment = "unescaped_html_markup_reflection_demonstrated"
		r.Reason = "two independent inert HTML tags reflected verbatim with stable baseline; browser JavaScript execution not tested"
		r.Findings = append(r.Findings, Finding{Category: "Reflected HTML injection", Status: "confirmed_raw_markup_reflection_in_approved_lab", Endpoint: r.Endpoint, Parameter: "name", Severity: "unrated", Evidence: "two independent inert markup probes were returned unescaped", Exploitability: r.ExploitabilityAssessment, Limitations: "Not a confirmed XSS finding; no JavaScript execution or browser DOM inspection performed", Remediation: "Contextually encode untrusted output and use templating with automatic HTML escaping"})
	} else {
		r.Assessment = "not_demonstrated"
		r.ExploitabilityAssessment = "not_demonstrated"
		r.Reason = "both independent raw markup probes were not reflected verbatim; no HTML injection or XSS claim"
	}
	return r, nil
}
