package dvwafi

// Run performs only seven fixed GET requests against an explicitly approved
// private DVWA deployment. The traversal target is DVWA's own public CSS file;
// no system paths, files outside DVWA, cookies, or response bodies are exported.
import (
	"context"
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
)

const MaxRequests = 7

const (
	file1     = "file1.php"
	file2     = "file2.php"
	traversal = "../../dvwa/css/main.css"
	missing   = "../../dvwa/css/vulnora-approved-missing-control.css"
)

var securityRE = regexp.MustCompile(`(?is)Security\s*Level\s*:\s*</?[^>]*>?\s*(low|medium|high|impossible)\b`)
var loginRE = regexp.MustCompile(`(?is)<input\b[^>]*name\s*=\s*["'](?:username|password)["']`)
var envRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

type Options struct {
	Target             string
	CookieEnv          string
	Security           string
	Active, Authorized bool
	Timeout            time.Duration
}

type Result struct {
	Status                 string
	R1Outcome              string
	R7Outcome              string
	Reason                 string
	Requests               int
	SecurityVerifiedBefore bool
	SecurityVerifiedAfter  bool
	Confirmed              bool
	SelectionObserved      bool
	TraversalMatched       bool
}

func safeCookie(raw, level string) bool {
	if len(raw) < 10 || len(raw) > 4096 || strings.ContainsAny(raw, "\r\n\x00") {
		return false
	}
	seen := map[string]string{}
	for _, part := range strings.Split(raw, ";") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) != 2 || !envRE.MatchString(strings.TrimSpace(kv[0])) || kv[1] == "" {
			return false
		}
		k := strings.TrimSpace(kv[0])
		if _, found := seen[k]; found {
			return false
		}
		seen[k] = strings.TrimSpace(kv[1])
	}
	return seen["PHPSESSID"] != "" && seen["security"] == level
}

func approvedRoot(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u == nil || u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "/dvwa/" {
		return nil, errors.New("exact private HTTP /dvwa/ root required")
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil || ip.To4() == nil || (!ip.IsPrivate() && !ip.IsLoopback()) {
		return nil, errors.New("private IPv4 target required")
	}
	if p := u.Port(); p != "" && p != "80" && p != "8080" && !ip.IsLoopback() {
		return nil, errors.New("approved DVWA HTTP port required")
	}
	return u, nil
}

// classify uses content only transiently. Distinct known safe control markers
// must not appear in baseline or negative response; success cannot be inferred
// from a 200, a PHP warning, or the presence of a filename alone.
func classify(level string, bodies [5]string) (bool, bool) {
	const first = "<h3>File 1</h3>"
	const second = "<h3>File 2</h3>"
	selection := strings.Contains(bodies[1], first) && !strings.Contains(bodies[1], second) &&
		strings.Contains(bodies[2], second) && !strings.Contains(bodies[2], first) &&
		!strings.Contains(bodies[0], first) && !strings.Contains(bodies[0], second)
	const cssA = "div#container {"
	const cssB = "div.vulnerable_code_area {"
	css := strings.Contains(bodies[3], cssA) && strings.Contains(bodies[3], cssB) &&
		!strings.Contains(bodies[0], cssA) && !strings.Contains(bodies[4], cssA) &&
		!strings.Contains(bodies[4], cssB) &&
		!strings.Contains(bodies[1], cssA) && !strings.Contains(bodies[2], cssA)
	return selection, level == "low" && css
}

func Run(ctx context.Context, o Options) (Result, error) {
	result := Result{Status: "not_assessed", R1Outcome: "not_assessed", R7Outcome: "not_assessed"}
	if !o.Active || !o.Authorized {
		return result, errors.New("explicit -active -authorize-lab required")
	}
	root, err := approvedRoot(o.Target)
	if err != nil {
		return result, err
	}
	if o.Security != "low" && o.Security != "high" {
		return result, errors.New("approved DVWA low/high cookie required")
	}
	if !envRE.MatchString(o.CookieEnv) {
		return result, errors.New("valid session cookie environment name required")
	}
	cookie := os.Getenv(o.CookieEnv)
	if !safeCookie(cookie, o.Security) {
		return result, errors.New("matching DVWA session and security cookies required")
	}
	if o.Timeout < time.Second || o.Timeout > 15*time.Second {
		return result, errors.New("timeout must be 1..15s")
	}
	client := &http.Client{Timeout: o.Timeout, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	request := func(path string, q url.Values) (string, error) {
		if result.Requests >= MaxRequests {
			return "", errors.New("fixed request cap exceeded")
		}
		dest := root.ResolveReference(&url.URL{Path: path})
		dest.RawQuery = q.Encode()
		req, e := http.NewRequestWithContext(ctx, "GET", dest.String(), nil)
		if e != nil {
			return "", e
		}
		req.Header.Set("Cookie", cookie)
		req.Header.Set("Accept", "text/html")
		// This function has only two fixed in-scope HTTP paths; traversal is a
		// query *value*, never an HTTP path or second-host request.
		if dest.Path != "/dvwa/security.php" && dest.Path != "/dvwa/vulnerabilities/fi/" {
			return "", errors.New("unapproved endpoint")
		}
		resp, e := client.Do(req)
		result.Requests++
		if e != nil {
			return "", e
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return "", fmt.Errorf("HTTP status %d", resp.StatusCode)
		}
		if !strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/html") {
			return "", errors.New("expected HTML response")
		}
		data, e := io.ReadAll(io.LimitReader(resp.Body, 256*1024+1))
		if e != nil {
			return "", e
		}
		if len(data) > 256*1024 {
			return "", errors.New("HTML response exceeds 256KiB")
		}
		if loginRE.Match(data) {
			return "", errors.New("login page returned")
		}
		return string(data), nil
	}
	security := func() error {
		page, e := request("security.php", nil)
		if e != nil {
			return e
		}
		if !strings.Contains(strings.ToLower(page), "logout.php") {
			return errors.New("authenticated logout link absent")
		}
		match := securityRE.FindStringSubmatch(page)
		if len(match) < 2 || match[1] != o.Security {
			return errors.New("effective security level mismatch")
		}
		return nil
	}
	if e := security(); e != nil {
		result.Reason = "DVWA security preflight unavailable or mismatched"
		return result, nil
	}
	result.SecurityVerifiedBefore = true
	result.Status = "inconclusive"
	result.R1Outcome = "inconclusive"
	result.R7Outcome = "inconclusive"
	var bodies [5]string
	inputs := []string{"include.php", file1, file2, traversal, missing}
	for i, input := range inputs {
		body, e := request("vulnerabilities/fi/", url.Values{"page": {input}})
		if e != nil {
			result.Reason = "fixed DVWA file inclusion control failed: " + e.Error()
			return result, nil
		}
		bodies[i] = body
		if i == 0 && (!strings.Contains(body, "?page=file1.php") || !strings.Contains(body, "?page=file2.php") || !strings.Contains(body, "Vulnerability: File Inclusion")) {
			result.Reason = "official DVWA file inclusion fixture markers missing"
			return result, nil
		}
	}
	if e := security(); e != nil {
		result.Reason = "DVWA security postflight unavailable or mismatched"
		return result, nil
	}
	result.SecurityVerifiedAfter = true
	result.Status = "completed"
	selection, traversed := classify(o.Security, bodies)
	result.SelectionObserved = selection
	result.TraversalMatched = traversed
	if selection {
		result.R1Outcome = "file_selection_observed"
	} else {
		result.R1Outcome = "inconclusive"
	}
	if o.Security == "low" && selection && traversed {
		result.R1Outcome = "controlled_file_inclusion_verified"
		result.R7Outcome = "controlled_path_traversal_verified"
		result.Confirmed = true
		result.Reason = "two distinct approved file selections and one fixed in-application CSS traversal produced unique markers, absent from baseline and missing-file controls; no sensitive file accessed"
	} else if selection && !traversed {
		result.R7Outcome = "not_demonstrated"
		result.Reason = "approved file selection worked, but fixed CSS traversal did not produce both independently checked content markers; no traversal vulnerability claim"
	} else {
		result.Reason = "expected safe file selections or traversal control relationships not established; no vulnerability claim"
	}
	return result, nil
}
