// labacceptance runs five bounded, non-destructive tests against an explicitly
// selected LOCAL PHP fixture. Evidence is deliberately scoped to this lab.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"strings"
	"time"
)

type Check struct {
	ID           string `json:"id"`
	Requirement  string `json:"requirement"`
	Status       string `json:"status"`
	Detail       string `json:"detail"`
	HTTPRequests int    `json:"http_requests"`
}
type Report struct {
	Version     string   `json:"version"`
	Scope       string   `json:"scope"`
	Target      string   `json:"target"`
	Decision    string   `json:"decision"`
	Requests    int      `json:"requests"`
	MaxRequests int      `json:"max_requests"`
	Checks      []Check  `json:"checks"`
	Limitations []string `json:"limitations"`
}
type runner struct {
	base     string
	client   *http.Client
	requests int
	limit    int
}

func (r *runner) get(q url.Values) (int, string, http.Header, error) {
	u := r.base + "/index.php?" + q.Encode()
	return r.send("GET", u, "", nil)
}
func (r *runner) send(method, path, ct string, payload []byte) (int, string, http.Header, error) {
	if r.requests >= r.limit {
		return 0, "", nil, errors.New("request budget exceeded")
	}
	r.requests++
	req, err := http.NewRequest(method, path, bytes.NewReader(payload))
	if err != nil {
		return 0, "", nil, err
	}
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return 0, "", nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8193))
	if err != nil {
		return 0, "", nil, err
	}
	if len(body) > 8192 {
		return 0, "", nil, errors.New("response exceeds 8192 byte limit")
	}
	return resp.StatusCode, string(body), resp.Header, nil
}
func (r *runner) postFile(mode string) (int, string, error) {
	return r.postFixture("upload", mode, "vulnora-proof.txt", "VULNORA_BENIGN_UPLOAD_09938")
}
func (r *runner) postFixture(area, mode, filename, content string) (int, string, error) {
	var b bytes.Buffer
	w := multipart.NewWriter(&b)
	f, err := w.CreateFormFile("file", filename)
	if err != nil {
		return 0, "", err
	}
	if _, err = f.Write([]byte(content)); err != nil {
		return 0, "", err
	}
	if err = w.Close(); err != nil {
		return 0, "", err
	}
	code, body, _, err := r.send("POST", r.base+"/index.php?area="+area+"&mode="+mode, w.FormDataContentType(), b.Bytes())
	return code, body, err
}

func (r *runner) check(id, area, detail string, ok bool, requestBefore int) Check {
	status := "failed"
	if ok {
		status = "passed"
	}
	return Check{ID: id, Requirement: area, Status: status, Detail: detail, HTTPRequests: r.requests - requestBefore}
}
func query(items ...string) url.Values {
	q := url.Values{}
	for i := 0; i+1 < len(items); i += 2 {
		q.Set(items[i], items[i+1])
	}
	return q
}
func run(r *runner) Report {
	out := Report{Version: "0.99.37-coverage", Scope: "purpose_built_local_php_fixture_only", Target: r.base, Decision: "passed_scoped", MaxRequests: r.limit, Limitations: []string{
		"R2: SAPI and configuration observed; memory corruption, stale worker state, CGI arg injection and PHP2Shell are NOT assessed",
		"R3: benign script execution and secure rejection tested only in disposable lab; real deployment policy is NOT assessed",
		"R4: fixture object wakeup observed; real application gadget chains and arbitrary object side effects are NOT assessed",
		"R7: fixed file read outside the fixture document root demonstrated; arbitrary traversal is NOT assessed",
		"R8: anonymous/admin restrictions and session cookie properties observed for the fixture only; real application RBAC is NOT assessed",
	}}
	appendCheck := func(c Check) {
		out.Checks = append(out.Checks, c)
		if c.Status != "passed" {
			out.Decision = "failed"
		}
	}
	before := r.requests
	c, body, _, e := r.get(query("area", "runtime"))
	var p struct {
		SAPI       string `json:"sapi"`
		PHPVersion string `json:"php_version"`
	}
	_ = json.Unmarshal([]byte(body), &p)
	appendCheck(r.check("R2_runtime_prerequisite", "R2", "Actual PHP SAPI is "+p.SAPI+"; no memory/CGI exploit attempted", e == nil && c == 200 && p.SAPI == "cli-server" && p.PHPVersion != "", before))
	before = r.requests
	c, body, e = r.postFile("vulnerable")
	ok := e == nil && c == 200 && body == "UPLOAD_PUBLIC"
	c2, b2, _, e2 := r.get(query("area", "upload-check", "mode", "vulnerable"))
	ok = ok && e2 == nil && c2 == 200 && b2 == "VULNORA_BENIGN_UPLOAD_09938"
	c3, b3, _, e3 := r.get(query("area", "upload-check", "mode", "cleanup"))
	ok = ok && e3 == nil && c3 == 200 && b3 == "CLEANED"
	c4, b4, _, e4 := r.get(query("area", "upload-check", "mode", "vulnerable"))
	ok = ok && e4 == nil && c4 == 404 && b4 == "NOT_PUBLIC"
	appendCheck(r.check("R3_public_upload_control", "R3", "Only fixed benign .txt marker public and removed; no executable file tested", ok, before))
	before = r.requests
	c, body, e = r.postFile("secure")
	c2, b2, _, e2 = r.get(query("area", "upload-check", "mode", "vulnerable"))
	appendCheck(r.check("R3_private_upload_control", "R3", "Secure fixture does not store upload in public directory", e == nil && e2 == nil && c == 200 && body == "UPLOAD_PRIVATE_ONLY" && c2 == 404 && b2 == "NOT_PUBLIC", before))
	before = r.requests
	script := `<?php echo "VULNORA_SCRIPT_EXEC_09938"; ?>`
	// The uploaded PHP source is an immutable echo canary, not arbitrary user-supplied code.
	c, body, e = r.postFixture("script-upload", "vulnerable", "vulnora-script.php", script)
	c2, b2, _, e2 = r.send("GET", r.base+"/acceptance-temporary/vulnora-script.php", "", nil)
	c3, b3, _, e3 = r.get(query("area", "script-cleanup"))
	c4, _, _, e4 = r.send("GET", r.base+"/acceptance-temporary/vulnora-script.php", "", nil)
	ok = e == nil && e2 == nil && e3 == nil && e4 == nil && c == 200 && body == "SCRIPT_STORED" && c2 == 200 && b2 == "VULNORA_SCRIPT_EXEC_09938" && c3 == 200 && b3 == "CLEANED" && c4 == 404
	appendCheck(r.check("R3_php_execution_control", "R3", "Fixed benign PHP script executed in intentionally vulnerable upload storage and was removed", ok, before))
	before = r.requests
	c, body, e = r.postFixture("script-upload", "secure", "vulnora-script.php", script)
	c2, _, _, e2 = r.send("GET", r.base+"/acceptance-temporary/vulnora-script.php", "", nil)
	appendCheck(r.check("R3_php_rejection_control", "R3", "Secure fixture rejected fixed PHP upload and no PHP script was accessible", e == nil && e2 == nil && c == 415 && body == "PHP_UPLOAD_REJECTED" && c2 == 404, before))
	before = r.requests
	canary := "O:23:\"VulnoraAcceptanceCanary\":0:{}"
	c, body, _, e = r.get(query("area", "deser", "mode", "vulnerable", "data", canary))
	c2, b2, _, e2 = r.get(query("area", "deser", "mode", "secure", "data", canary))
	appendCheck(r.check("R4_positive_negative", "R4", "Object wakeup marker only on fixture vulnerable endpoint", e == nil && e2 == nil && c == 200 && c2 == 200 && strings.Contains(body, "VULNORA_WAKEUP_09938") && !strings.Contains(b2, "VULNORA_WAKEUP_09938"), before))
	before = r.requests
	c, body, _, e = r.get(query("area", "traversal", "mode", "vulnerable", "file", "../canary.txt"))
	c2, b2, _, e2 = r.get(query("area", "traversal", "mode", "secure", "file", "../canary.txt"))
	appendCheck(r.check("R7_outside_root_marker", "R7", "Fixed outside-document-root file read; secure fixture denies", e == nil && e2 == nil && c == 200 && strings.TrimSpace(body) == "VULNORA_OUTSIDE_WEB_ROOT_CANARY_09938" && c2 == 403 && b2 == "BLOCKED", before))
	before = r.requests
	c, body, _, e = r.get(query("area", "session", "mode", "admin"))
	c2, b2, _, e2 = r.get(query("area", "session", "mode", "viewer"))
	appendCheck(r.check("R8_anonymous_controls", "R8", "Unauthenticated admin and viewer requests denied", e == nil && e2 == nil && c == 403 && body == "DENIED" && c2 == 403 && b2 == "DENIED", before))
	before = r.requests
	c, body, h, e := r.get(query("area", "session", "mode", "login"))
	c2, b2, _, e2 = r.get(query("area", "session", "mode", "viewer"))
	c3, b3, _, e3 = r.get(query("area", "session", "mode", "admin"))
	cookieSeen := false
	for _, cookie := range h.Values("Set-Cookie") {
		if strings.Contains(cookie, "HttpOnly") && strings.Contains(cookie, "SameSite=Lax") && strings.Contains(cookie, "PHPSESSID=") {
			cookieSeen = true
		}
	}
	appendCheck(r.check("R8_authenticated_controls", "R8", "Session cookie is HttpOnly/SameSite=Lax; viewer allowed, admin denied", e == nil && e2 == nil && e3 == nil && cookieSeen && c == 200 && body == "SESSION_VIEWER" && c2 == 200 && b2 == "VIEWER_GRANTED" && c3 == 403 && b3 == "DENIED", before))
	out.Requests = r.requests
	return out
}
func validateBase(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" || u.Hostname() == "" {
		return errors.New("base must be an http://127.0.0.1:<port> URL without path or credentials")
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil || !ip.Equal(net.ParseIP("127.0.0.1")) {
		return errors.New("only literal 127.0.0.1 is permitted")
	}
	if u.Port() == "" {
		return errors.New("explicit loopback port required")
	}
	return nil
}

func main() {
	base := flag.String("base", "", "explicit loopback PHP fixture base URL")
	approval := flag.Bool("authorize-lab", false, "affirm local lab authorization")
	output := flag.String("output", "coverage-v09937.json", "JSON output path")
	flag.Parse()
	if !*approval {
		fatal("-authorize-lab required")
	}
	if err := validateBase(*base); err != nil {
		fatal(err.Error())
	}
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Timeout: 4 * time.Second, Jar: jar, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}
	r := &runner{base: strings.TrimSuffix(*base, "/"), client: c, limit: 22}
	report := run(r)
	b, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		fatal(err.Error())
	}
	b = append(b, '\n')
	if err = os.WriteFile(*output, b, 0600); err != nil {
		fatal(err.Error())
	}
	sum := sha256.Sum256(b)
	fmt.Printf("Lab acceptance %s: %d checks, %d/%d requests, SHA-256=%s | %s\n", report.Decision, len(report.Checks), report.Requests, report.MaxRequests, hex.EncodeToString(sum[:]), *output)
	for _, v := range report.Checks {
		fmt.Printf("  %s: %s (%d requests)\n", v.ID, v.Status, v.HTTPRequests)
	}
	if report.Decision != "passed_scoped" {
		os.Exit(1)
	}
}
func fatal(v string) { fmt.Fprintln(os.Stderr, "labacceptance:", v); os.Exit(2) }
