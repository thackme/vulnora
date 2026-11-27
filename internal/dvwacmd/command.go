// Package dvwacmd tests bounded POST-based command interpretation in an authorized DVWA lab.
package dvwacmd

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
	Name             string `json:"name"`
	HTTPStatus       int    `json:"http_status"`
	SHA256           string `json:"body_sha256"`
	OutputMarkerSeen bool   `json:"output_marker_seen"`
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
var formRE = regexp.MustCompile(`(?is)<form\b[^>]*method\s*=\s*["']POST["'][^>]*>.*?</form\s*>`)
var inputTagRE = regexp.MustCompile(`(?is)<input\b[^>]*>`)
var attrRE = regexp.MustCompile(`(?is)([a-zA-Z_:][a-zA-Z0-9_:.-]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
var pingRE = regexp.MustCompile(`(?im)^\s*(?:PING\s+127\.0\.0\.1\s+\(127\.0\.0\.1\)|Pinging\s+127\.0\.0\.1\s+with\s+\d+\s+bytes\s+of\s+data:)`)
var pingReplyRE = regexp.MustCompile(`(?im)^\s*(?:\d+\s+bytes\s+from\s+127\.0\.0\.1|Reply from 127\.0\.0\.1:)`)
var preRE = regexp.MustCompile(`(?is)<pre(?:\s[^>]*)?>(.*?)</pre\s*>`)
var tagsRE = regexp.MustCompile(`(?s)<[^>]*>`)

func validate(o Options) (*url.URL, string, time.Duration, error) {
	if !o.Authorized || !o.Active {
		return nil, "", 0, errors.New("-authorize-lab and -active required")
	}
	u, e := url.Parse(o.Target)
	if e != nil || u == nil || u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || !strings.HasSuffix(u.Path, "/dvwa/") {
		return nil, "", 0, errors.New("requires HTTP private IPv4 DVWA root ending /dvwa/")
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil || ip.To4() == nil || !(ip.IsPrivate() || ip.IsLoopback()) {
		return nil, "", 0, errors.New("private IPv4 or loopback only")
	}
	if u.Port() != "" && u.Port() != "80" && u.Port() != "8080" && !ip.IsLoopback() {
		return nil, "", 0, errors.New("private lab port must be 80 or 8080")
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
		return nil, "", 0, errors.New("invalid cookie")
	}
	values := map[string]string{}
	for _, part := range strings.Split(cookie, ";") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) != 2 || !nameRE.MatchString(kv[0]) || kv[1] == "" || values[kv[0]] != "" {
			return nil, "", 0, errors.New("malformed cookies")
		}
		values[kv[0]] = kv[1]
	}
	if values["PHPSESSID"] == "" || values["security"] != o.Security {
		return nil, "", 0, errors.New("PHPSESSID and matching security cookie required")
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
func hasOutputMarker(body, marker string) bool {
	for _, m := range preRE.FindAllStringSubmatch(body, -1) {
		plain := html.UnescapeString(tagsRE.ReplaceAllString(m[1], ""))
		for _, line := range strings.Split(strings.ReplaceAll(plain, "\r", ""), "\n") {
			if strings.TrimSpace(line) == marker {
				return true
			}
		}
	}
	return false
}

// attrs preserves the exact case-sensitive value of HTML form field names.
func attrs(tag string) map[string]string {
	result := map[string]string{}
	for _, match := range attrRE.FindAllStringSubmatch(tag, -1) {
		value := match[2]
		if match[3] != "" {
			value = match[3]
		}
		if match[4] != "" {
			value = match[4]
		}
		result[strings.ToLower(match[1])] = html.UnescapeString(value)
	}
	return result
}

// commandFormFields requires a single unambiguous DVWA POST form. The submit
// control name and value are taken from the page, never hardcoded or normalized.
func commandFormFields(page string) (string, string, error) {
	matched := 0
	submitName, submitValue := "", ""
	for _, form := range formRE.FindAllString(page, -1) {
		action := attrs(form[:strings.Index(form, ">")+1])["action"]
		if action != "" && action != "#" {
			continue
		}
		inputCount, submitCount := 0, 0
		candidateName, candidateValue := "", ""
		for _, tag := range inputTagRE.FindAllString(form, -1) {
			a := attrs(tag)
			switch {
			case a["name"] == "ip" && (a["type"] == "" || strings.EqualFold(a["type"], "text")):
				inputCount++
			case strings.EqualFold(a["type"], "submit"):
				submitCount++
				candidateName, candidateValue = a["name"], a["value"]
			}
		}
		if inputCount == 1 {
			if submitCount != 1 || candidateName == "" || candidateName == "ip" || candidateValue == "" {
				return "", "", errors.New("command POST form missing unique named submit control")
			}
			matched++
			submitName, submitValue = candidateName, candidateValue
		}
	}
	if matched != 1 {
		return "", "", errors.New("unique approved POST form with ip input not found")
	}
	return submitName, submitValue, nil
}

// pingPlatform identifies the output format of the *executed* baseline ping.
// Unknown formats fail closed: never guess a shell dialect for an active probe.
func pingPlatform(body string) string {
	for _, m := range preRE.FindAllStringSubmatch(body, -1) {
		plain := html.UnescapeString(tagsRE.ReplaceAllString(m[1], ""))
		if !pingReplyRE.MatchString(plain) || !pingRE.MatchString(plain) {
			continue
		}
		if regexp.MustCompile(`(?im)^\s*Pinging\s+127\.0\.0\.1\s+with\s+\d+\s+bytes\s+of\s+data:`).MatchString(plain) {
			return "windows_cmd"
		}
		if regexp.MustCompile(`(?im)^\s*PING\s+127\.0\.0\.1\s+\(127\.0\.0\.1\)`).MatchString(plain) {
			return "posix_shell"
		}
	}
	return "unknown"
}

func pingBaselineObserved(body string) bool {
	for _, m := range preRE.FindAllStringSubmatch(body, -1) {
		plain := html.UnescapeString(tagsRE.ReplaceAllString(m[1], ""))
		if pingRE.MatchString(plain) && pingReplyRE.MatchString(plain) {
			return true
		}
	}
	return false
}

func Run(ctx context.Context, o Options) (Result, error) {
	r := Result{Status: "not_assessed", Authentication: "unverified", Assessment: "not_assessed", ExploitabilityAssessment: "not_assessed", MaxRequests: 7, Probes: []Probe{}, Findings: []Finding{}, Note: "Private DVWA laboratory only. Fixed harmless echo markers, no destructive commands, network callbacks, payload bodies or cookies exported. Negative results are test-specific."}
	root, cookie, timeout, e := validate(o)
	if e != nil {
		return r, e
	}
	r.Target = root.String()
	r.SecurityLevel = o.Security
	r.Parameter = "ip"
	r.Endpoint = root.ResolveReference(&url.URL{Path: "vulnerabilities/exec/"}).String()
	client := &http.Client{Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}
	request := func(path, method string, params url.Values) (string, int, string, error) {
		if r.Requests >= r.MaxRequests {
			return "", 0, "", errors.New("request budget exhausted")
		}
		dest := root.ResolveReference(&url.URL{Path: path})
		var reader io.Reader
		if method == "POST" {
			reader = strings.NewReader(params.Encode())
		} else if len(params) != 0 {
			dest.RawQuery = params.Encode()
		}
		req, er := http.NewRequestWithContext(ctx, method, dest.String(), reader)
		if er != nil {
			return "", 0, "", er
		}
		req.Header.Set("Cookie", cookie)
		req.Header.Set("Accept", "text/html")
		if method == "POST" {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		resp, er := client.Do(req)
		r.Requests++
		if er != nil {
			return "", 0, "", er
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return "", resp.StatusCode, "", fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
		}
		if !strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/html") {
			return "", resp.StatusCode, "", errors.New("non-HTML response")
		}
		b, er := io.ReadAll(io.LimitReader(resp.Body, 256*1024+1))
		if er != nil {
			return "", 0, "", er
		}
		if len(b) > 256*1024 {
			return "", 0, "", errors.New("oversized response")
		}
		body := string(b)
		if loginRE.MatchString(body) {
			return "", resp.StatusCode, "", errors.New("login form returned")
		}
		sum := sha256.Sum256(b)
		return body, resp.StatusCode, hex.EncodeToString(sum[:]), nil
	}
	security := func() error {
		body, _, _, er := request("security.php", "GET", nil)
		if er != nil {
			return er
		}
		if !strings.Contains(strings.ToLower(body), "logout.php") {
			return errors.New("authenticated logout link missing")
		}
		m := secRE.FindStringSubmatch(body)
		if len(m) < 2 || m[1] != o.Security {
			return errors.New("effective security mismatch")
		}
		return nil
	}
	if er := security(); er != nil {
		r.Reason = "security preflight: " + er.Error()
		return r, nil
	}
	r.Authentication = "authenticated_verified"
	r.SecurityVerifiedBefore = true
	page, _, _, er := request("vulnerabilities/exec/", "GET", nil)
	if er != nil {
		r.Reason = "command form preflight: " + er.Error()
		return r, nil
	}
	submitName, submitValue, formErr := commandFormFields(page)
	if formErr != nil {
		r.Reason = "command form preflight: " + formErr.Error()
		return r, nil
	}
	nonce := make([]byte, 8)
	if _, er = rand.Read(nonce); er != nil {
		return r, er
	}
	token := hex.EncodeToString(nonce)
	// Select two valid, harmless shell separators for the target OS, derived
	// only from a successfully executed and verified baseline below.
	inputs := []struct{ name, value, marker string }{
		{"baseline", "127.0.0.1", ""},
	}

	r.Assessment = "inconclusive"
	baselineStatus := 0
	baselineObserved := false
	baselineRepeated := false
	foundMarkers := 0
	for i := 0; i < len(inputs); i++ {
		item := inputs[i]
		body, status, hash, er := request("vulnerabilities/exec/", "POST", url.Values{"ip": {item.value}, submitName: {submitValue}})
		if er != nil {
			r.Reason = "POST assessment interrupted: " + er.Error()
			return r, nil
		}
		p := Probe{Name: item.name, HTTPStatus: status, SHA256: hash}
		if item.marker != "" {
			p.OutputMarkerSeen = hasOutputMarker(body, item.marker)
			if p.OutputMarkerSeen {
				foundMarkers++
			}
		}
		if item.name == "baseline" {
			baselineStatus = status
			baselineObserved = pingBaselineObserved(body)
			if baselineObserved {
				switch pingPlatform(body) {
				case "windows_cmd":
					inputs = append(inputs,
						struct{ name, value, marker string }{"ampersand", "127.0.0.1 & echo VULNORA_CMD_A_" + token, "VULNORA_CMD_A_" + token},
						struct{ name, value, marker string }{"and_chain", "127.0.0.1 && echo VULNORA_CMD_B_" + token, "VULNORA_CMD_B_" + token})
				case "posix_shell":
					inputs = append(inputs,
						struct{ name, value, marker string }{"semicolon", "127.0.0.1; echo VULNORA_CMD_A_" + token, "VULNORA_CMD_A_" + token},
						struct{ name, value, marker string }{"and_chain", "127.0.0.1 && echo VULNORA_CMD_B_" + token, "VULNORA_CMD_B_" + token})
				default:
					baselineObserved = false
				}
				if baselineObserved {
					inputs = append(inputs, struct{ name, value, marker string }{"baseline_repeat", "127.0.0.1", ""})
				}
			}
		}
		if item.name == "baseline_repeat" {
			baselineRepeated = pingBaselineObserved(body) && status == baselineStatus
		}
		r.Probes = append(r.Probes, p)
		// Do not submit injection controls when a normal POST did not execute.
		if item.name == "baseline" && !baselineObserved {
			r.Status = "completed"
			r.Reason = "baseline POST did not demonstrate an identifiable executed ping; no injection controls sent"
			return r, nil
		}
	}
	if er := security(); er != nil {
		r.Reason = "security postflight: " + er.Error()
		return r, nil
	}
	r.SecurityVerifiedAfter = true
	if !baselineRepeated {
		r.Reason = "repeated ping baseline missing or HTTP status changed; insufficient evidence"
		return r, nil
	}
	r.Status = "completed"
	if foundMarkers == 2 {
		r.Assessment = "confirmed_lab_post_command_interpretation"
		r.ExploitabilityAssessment = "bounded_shell_separator_echo_demonstrated"
		r.Reason = "two distinct fixed echo markers appeared as complete lines within command-output pre blocks; repeated ping baseline behavior and HTTP status stable; no broader command execution claimed"
		r.Findings = append(r.Findings, Finding{Category: "Command injection", Status: "confirmed_in_approved_lab", Endpoint: r.Endpoint, Parameter: "ip", Severity: "unrated", Evidence: "Two distinct controlled shell separator echo markers returned as complete command-output lines; see probes", Exploitability: r.ExploitabilityAssessment, Limitations: "DVWA-specific non-destructive command interpretation. No arbitrary OS access, privilege escalation, or data access established.", Remediation: "Avoid invoking shells with untrusted input; use direct system APIs and strict validation."})
	} else {
		r.Assessment = "not_demonstrated"
		r.ExploitabilityAssessment = "not_demonstrated"
		r.Reason = "two approved command-output markers were not both observed; no vulnerability claim"
	}
	return r, nil
}
