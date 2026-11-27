// v09948mutauth: bounded, authorization-scoped Mutillidae login/upload and PHP-info evidence review.
// No response bodies, cookies, credentials, or hidden form values are written to reports.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

const maxResponse = 1024 * 1024
const prefix = "/mutillidae/"
const loginPath = "/mutillidae/index.php?page=login.php"
const uploadPath = "/mutillidae/index.php?page=upload-file.php"
const phpInfoPath = "/mutillidae/index.php?page=phpinfo.php"
const toggleSecurityPath = "/mutillidae/index.php?do=toggle-security&page=upload-file.php"

type Check struct {
	Name       string `json:"name"`
	Area       string `json:"area"`
	Status     string `json:"status"`
	HTTPStatus int    `json:"http_status,omitempty"`
	DurationMS int64  `json:"duration_ms"`
	BodySHA256 string `json:"body_sha256,omitempty"`
	Detail     string `json:"detail"`
}
type Report struct {
	Version  string   `json:"version"`
	Decision string   `json:"decision"`
	Target   string   `json:"target"`
	Requests int      `json:"requests"`
	Checks   []Check  `json:"checks"`
	Pending  []string `json:"pending"`
}
type Result struct {
	code     int
	body     []byte
	hash     string
	ms       int64
	location string
	headers  http.Header
}
type Runner struct {
	base                  string
	c                     *http.Client
	report                Report
	maxRequests           int
	requireValidatedLevel bool
}

func validateOrigin(raw, allow string) (string, error) {
	u, e := url.Parse(raw)
	if e != nil || u == nil || u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", errors.New("plain HTTP origin required")
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil || ip.To4() == nil || (!ip.IsPrivate() && !ip.IsLoopback()) || u.Hostname() != allow {
		return "", errors.New("exact authorized private IPv4 required")
	}
	if u.Port() != "" && u.Port() != "80" && !ip.IsLoopback() {
		return "", errors.New("only port 80 permitted for remote lab")
	}
	return "http://" + u.Host, nil
}
func scopedPath(raw string) (string, error) {
	if !strings.HasPrefix(raw, prefix) || strings.ContainsAny(raw, "\\\r\n") || strings.Contains(raw, "//") {
		return "", errors.New("path outside Mutillidae scope")
	}
	u, e := url.ParseRequestURI(raw)
	if e != nil || u.Host != "" || u.Fragment != "" || !strings.HasPrefix(u.Path, prefix) || strings.Contains(u.Path, "..") || strings.Contains(strings.ToLower(raw), "%2f") || strings.Contains(strings.ToLower(raw), "%5c") || strings.Contains(strings.ToLower(raw), "%2e") {
		return "", errors.New("unsafe Mutillidae request path")
	}
	// Only allow the application router and its login/upload/phpinfo destinations.
	if u.Path != "/mutillidae/index.php" {
		return "", errors.New("only Mutillidae index router approved")
	}
	q, e := url.ParseQuery(u.RawQuery)
	if e != nil || len(q) > 2 || len(q.Get("page")) == 0 {
		return "", errors.New("unapproved query parameters")
	}
	p := q.Get("page")
	if p != "login.php" && p != "upload-file.php" && p != "phpinfo.php" {
		return "", errors.New("unapproved page")
	}
	if q.Get("do") != "" {
		if u.RequestURI() != toggleSecurityPath {
			return "", errors.New("only fixed approved security toggle permitted")
		}
		return u.RequestURI(), nil
	}
	for k, v := range q {
		if k != "page" && k != "redirectPage" {
			return "", errors.New("unapproved query key")
		}
		if len(v) != 1 || (k == "redirectPage" && v[0] != "upload-file.php") {
			return "", errors.New("unapproved query value")
		}
	}
	return u.RequestURI(), nil
}
func resolveAction(base, current, raw string) (string, error) {
	if raw == "" {
		return scopedPath(current)
	}
	origin, _ := url.Parse(base)
	cur, _ := url.Parse(base + current)
	v, e := url.Parse(strings.TrimSpace(raw))
	if e != nil || v.User != nil || v.Fragment != "" {
		return "", errors.New("unsafe form action")
	}
	dest := cur.ResolveReference(v)
	if dest.Scheme != origin.Scheme || dest.Host != origin.Host {
		return "", errors.New("form action leaves authorized origin")
	}
	return scopedPath(dest.RequestURI())
}
func newRunner(base string, timeout time.Duration) *Runner {
	jar, _ := cookiejar.New(nil)
	return &Runner{base: base, c: &http.Client{Timeout: timeout, Jar: jar, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, maxRequests: 16, report: Report{Version: "v0.99.48", Decision: "review_required", Target: base, Checks: []Check{}, Pending: []string{"R3: successful form execution does not independently prove safe upload policy or vulnerability exploitability.", "R9: phpinfo marker exposure requires review of effective access policy and severity.", "R1, R2, R4, R5, R6, R7, R8 and all mentor/v1scope acceptance remain subject to separate evidence."}}}
}
func (r *Runner) request(ctx context.Context, method, path, contentType string, body io.Reader) (Result, error) {
	var out Result
	if _, e := scopedPath(path); e != nil {
		return out, e
	}
	if r.report.Requests >= r.maxRequests {
		return out, errors.New("hard request budget exceeded")
	}
	req, e := http.NewRequestWithContext(ctx, method, r.base+path, body)
	if e != nil {
		return out, e
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	r.report.Requests++
	start := time.Now()
	res, e := r.c.Do(req)
	out.ms = time.Since(start).Milliseconds()
	if e != nil {
		return out, e
	}
	defer res.Body.Close()
	out.code = res.StatusCode
	out.location = res.Header.Get("Location")
	out.headers = res.Header.Clone()
	b, e := io.ReadAll(io.LimitReader(res.Body, maxResponse+1))
	if e != nil {
		return out, e
	}
	if len(b) > maxResponse {
		return out, errors.New("response limit exceeded")
	}
	out.body = b
	h := sha256.Sum256(b)
	out.hash = hex.EncodeToString(h[:])
	return out, nil
}
func (r *Runner) add(area, name, status, detail string, res Result) {
	r.report.Checks = append(r.report.Checks, Check{Area: area, Name: name, Status: status, Detail: detail, HTTPStatus: res.code, DurationMS: res.ms, BodySHA256: res.hash})
}

var formRE = regexp.MustCompile(`(?is)<form\b[^>]*>.*?</form\s*>`)
var tagRE = regexp.MustCompile(`(?is)<(?:form|input|button)\b[^>]*>`)
var attrRE = regexp.MustCompile(`(?i)([a-zA-Z][\w-]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)

func attrs(tag string) map[string]string {
	a := map[string]string{}
	for _, m := range attrRE.FindAllStringSubmatch(tag, -1) {
		v := m[2]
		if v == "" {
			v = m[3]
		}
		if v == "" {
			v = m[4]
		}
		a[strings.ToLower(m[1])] = v
	}
	return a
}

type htmlForm struct {
	Action      string
	Method      string
	Enctype     string
	Inputs      []map[string]string
	HasPassword bool
	FileField   string
}

func parseForms(html string) []htmlForm {
	var fs []htmlForm
	for _, s := range formRE.FindAllString(html, -1) {
		tags := tagRE.FindAllString(s, -1)
		if len(tags) == 0 {
			continue
		}
		a := attrs(tags[0])
		f := htmlForm{Action: a["action"], Method: strings.ToUpper(a["method"]), Enctype: strings.ToLower(a["enctype"])}
		for _, tag := range tags[1:] {
			p := attrs(tag)
			if p["name"] == "" {
				continue
			}
			f.Inputs = append(f.Inputs, p)
			switch strings.ToLower(p["type"]) {
			case "password":
				f.HasPassword = true
			case "file":
				f.FileField = p["name"]
			}
		}
		fs = append(fs, f)
	}
	return fs
}
func loginForm(fs []htmlForm) (htmlForm, bool) {
	for _, f := range fs {
		if f.HasPassword && f.Method == "POST" {
			return f, true
		}
	}
	return htmlForm{}, false
}
func uploadForm(fs []htmlForm) (htmlForm, bool) {
	for _, f := range fs {
		if f.FileField != "" && f.Method == "POST" && strings.Contains(f.Enctype, "multipart/form-data") {
			return f, true
		}
	}
	return htmlForm{}, false
}
func loginValues(f htmlForm, user, pass string) (url.Values, error) {
	v := url.Values{}
	var hasUser, hasPass bool
	for _, p := range f.Inputs {
		typ := strings.ToLower(p["type"])
		name := p["name"]
		switch typ {
		case "password":
			v.Set(name, pass)
			hasPass = true
		case "hidden":
			v.Set(name, p["value"])
		case "submit":
			if name != "" {
				v.Set(name, p["value"])
			}
		case "text", "email", "":
			if !hasUser {
				v.Set(name, user)
				hasUser = true
			}
		}
	}
	if !hasUser || !hasPass {
		return nil, errors.New("login form credentials not identifiable")
	}
	return v, nil
}
func redirectInScope(base, current, location string) bool {
	if location == "" {
		return false
	}
	_, e := resolveAction(base, current, location)
	return e == nil
}
func containsPHPInfo(body []byte) (int, int) {
	s := strings.ToLower(string(body))
	need := []string{"php version", "phpinfo()", "loaded configuration file", "configuration file (php.ini) path", "php credits"}
	n := 0
	for _, m := range need {
		if strings.Contains(s, m) {
			n++
		}
	}
	return n, len(need)
}

// securityLevel reads the visible application banner; it does not infer the
// setting from cookies, request parameters, or response status codes.
var htmlTags = regexp.MustCompile(`(?s)<[^>]*>`)
var levelLabel = regexp.MustCompile(`(?i)security\s+level\s*:\s*([0-5])\b`)

func securityLevel(body []byte) (int, bool) {
	plain := html.UnescapeString(htmlTags.ReplaceAllString(string(body), " "))
	plain = strings.Join(strings.Fields(plain), " ")
	m := levelLabel.FindStringSubmatch(plain)
	if len(m) != 2 {
		return 0, false
	}
	return int(m[1][0] - '0'), true
}
func validatedLevel(level int) bool { return level >= 2 && level <= 5 }

// ensureValidatedUploadLevel uses the application's native security toggle.
// This Mutillidae version cycles 0 -> 1 -> 5 -> 0; Level 2 is not selectable
// through that control. Level 5 shares the file validation and TEMP_DIRECTORY
// branches with Level 2. Never send files unless a subsequent independent GET
// confirms a validated level in the same cookie-jar session.
func validSecurityToggleRedirect(base, location string) bool {
	origin, e := url.Parse(base)
	if e != nil {
		return false
	}
	current, _ := url.Parse(base + uploadPath)
	next, e := current.Parse(location)
	if e != nil || next.Scheme != origin.Scheme || next.Host != origin.Host || next.Path != "/mutillidae/index.php" {
		return false
	}
	q, e := url.ParseQuery(next.RawQuery)
	if e != nil || len(q) != 2 || q.Get("page") != "upload-file.php" {
		return false
	}
	switch q.Get("popUpNotificationCode") {
	case "SL0", "SL1", "SL5":
		return true
	}
	return false
}

func (r *Runner) ensureValidatedUploadLevel(ctx context.Context, page Result) bool {
	level, ok := securityLevel(page.body)
	if !ok {
		r.add("R3", "security_level_preflight", "review_required", "security-level banner not identifiable; no uploads sent", page)
		return false
	}
	r.add("R3", "security_level_preflight", "observed", fmt.Sprintf("authenticated application banner reports security level %d", level), page)
	if validatedLevel(level) {
		r.add("R3", "security_level_verified", "passed_scoped", fmt.Sprintf("server-side upload validation mode %d verified in session", level), page)
		return true
	}
	for n := 0; n < 2; n++ {
		if level != 0 && level != 1 {
			break
		}
		response, e := r.request(ctx, "GET", toggleSecurityPath, "", nil)
		if e != nil || response.code != 302 || !validSecurityToggleRedirect(r.base, response.location) {
			r.add("R3", "security_toggle", "review_required", "security toggle did not return an approved application redirect; no uploads sent", response)
			return false
		}
		r.add("R3", "security_toggle", "observed", "native application security toggle returned scoped redirect", response)
		verified, e := r.request(ctx, "GET", uploadPath, "", nil)
		if e != nil || verified.code != 200 {
			r.add("R3", "security_level_verified", "review_required", "unable to verify security level after toggle; no uploads sent", verified)
			return false
		}
		nextLevel, recognized := securityLevel(verified.body)
		if !recognized || (level == 0 && nextLevel != 1) || (level == 1 && nextLevel != 5) {
			r.add("R3", "security_level_verified", "review_required", "unexpected security-level transition; no uploads sent", verified)
			return false
		}
		level = nextLevel
		r.add("R3", "security_level_verified", "observed", fmt.Sprintf("server-reported security level %d", level), verified)
		if validatedLevel(level) {
			r.add("R3", "security_level_verified", "passed_scoped", fmt.Sprintf("server-side upload validation mode %d verified in session", level), verified)
			return true
		}
	}
	r.report.Pending = append(r.report.Pending, "Could not reach a server-validated upload mode through the approved toggle; no uploads sent.")
	return false
}

func hasUploadSubmit(f htmlForm) bool {
	for _, p := range f.Inputs {
		if p["name"] == "upload-file-php-submit-button" && strings.EqualFold(p["type"], "submit") {
			return true
		}
	}
	return false
}

// The upload response is interpreted only through recognized, sanitized status
// phrases from Mutillidae. Never write the raw body or server paths to JSON.
// A failure explanation is a policy/compatibility diagnostic, not proof of an
// exploitable upload vulnerability.
func classifyUploadResponse(code int, body []byte, filename string) (string, string) {
	if code != http.StatusOK {
		return "review_required", fmt.Sprintf("HTTP %d; upload outcome not established", code)
	}
	s := strings.ToLower(string(body))
	filename = strings.ToLower(filename)
	moved := strings.Contains(s, "file moved to") && strings.Contains(s, filename)
	// These markers originate from the PHP upload-file.php validation branch.
	// Report only categories, not submitted paths, raw server messages or PHP
	// configuration values. A generic 'not allowed' somewhere in the navigation
	// must not be treated as an upload rejection.
	extRejected := regexp.MustCompile(`(?is)file\s+extension\s+[^<\s]{1,100}\s+not\s+allowed`).MatchString(s)
	mimeRejected := regexp.MustCompile(`(?is)file\s+type\s+[^<]{1,140}?\s+not\s+allowed`).MatchString(s)
	sizeRejected := regexp.MustCompile(`(?is)(?:file\s+size|exceeds\s+allowed\s+file\s+size)`).MatchString(s) && strings.Contains(s, "exceeds allowed file size")
	uploadError := strings.Contains(s, "error detected during file upload")
	moveFailure := strings.Contains(s, "unable to move php temp file")
	var reasons []string
	if extRejected {
		reasons = append(reasons, "extension_disallowed")
	}
	if mimeRejected {
		reasons = append(reasons, "mime_type_disallowed")
	}
	if sizeRejected {
		reasons = append(reasons, "size_limit_exceeded")
	}
	if uploadError {
		reasons = append(reasons, "php_upload_error")
	}
	if moveFailure {
		reasons = append(reasons, "move_failed")
	}
	if moved && len(reasons) == 0 {
		return "accepted_observed", "application reported move for the test filename; verify destination and cleanup; no execution claim"
	}
	if len(reasons) > 0 && !moved {
		return "rejected_observed", "upload rejection reason(s): " + strings.Join(reasons, ", ") + "; response values withheld"
	}
	if moved && len(reasons) > 0 {
		return "review_required", "contradictory move and rejection indicators; manually inspect response"
	}
	return "review_required", "HTTP 200 without a recognized per-upload success/rejection marker; inspect actual form submission and PHP handler"
}

func (r *Runner) perform(ctx context.Context, user, pass string, upload bool) Report {
	// R9: unauthenticated access confirmation, never export configuration values.
	info, e := r.request(ctx, "GET", phpInfoPath, "", nil)
	if e != nil {
		r.add("R9", "phpinfo_guest", "review_required", "request failed: "+e.Error(), info)
	} else {
		n, total := containsPHPInfo(info.body)
		status := "review_required"
		if info.code == 200 && n >= 3 {
			status = "exposure_candidate"
		}
		r.add("R9", "phpinfo_guest", status, fmt.Sprintf("unauthenticated HTTP %d; %d/%d PHP-info structural markers; values withheld", info.code, n, total), info)
	}
	// R3: explicit anonymous guard and form discovery.
	guard, e := r.request(ctx, "GET", uploadPath, "", nil)
	if e != nil {
		r.add("R3", "upload_guest", "review_required", "request failed: "+e.Error(), guard)
		return r.report
	}
	protected := guard.code == 302 && redirectInScope(r.base, uploadPath, guard.location)
	if protected {
		r.add("R3", "upload_guest", "passed_scoped", "unauthenticated upload redirected to approved in-app login", guard)
	} else {
		r.add("R3", "upload_guest", "review_required", fmt.Sprintf("HTTP %d; expected in-app login redirect not established", guard.code), guard)
	}
	if user == "" || pass == "" {
		r.report.Pending = append(r.report.Pending, "Mutillidae credentials not provided; authenticated upload controls were not attempted.")
		return r.report
	}
	page, e := r.request(ctx, "GET", loginPath, "", nil)
	if e != nil {
		r.add("R8", "mutillidae_login_form", "review_required", e.Error(), page)
		return r.report
	}
	form, ok := loginForm(parseForms(string(page.body)))
	if !ok || page.code != 200 {
		r.add("R8", "mutillidae_login_form", "review_required", "POST login form not found; credentials not submitted", page)
		return r.report
	}
	dest, e := resolveAction(r.base, loginPath, form.Action)
	if e != nil {
		r.add("R8", "mutillidae_login_form", "review_required", "login action rejected: "+e.Error(), page)
		return r.report
	}
	vals, e := loginValues(form, user, pass)
	if e != nil {
		r.add("R8", "mutillidae_login_form", "review_required", e.Error(), page)
		return r.report
	}
	r.add("R8", "mutillidae_login_form", "passed_scoped", "POST form discovered and login target in scope; input values withheld", page)
	res, e := r.request(ctx, "POST", dest, "application/x-www-form-urlencoded", strings.NewReader(vals.Encode()))
	if e != nil {
		r.add("R8", "mutillidae_login_post", "review_required", e.Error(), res)
		return r.report
	}
	r.add("R8", "mutillidae_login_post", "observed", fmt.Sprintf("HTTP %d; credentials and cookies withheld", res.code), res)
	access, e := r.request(ctx, "GET", uploadPath, "", nil)
	if e != nil {
		r.add("R3", "upload_authenticated", "review_required", e.Error(), access)
		return r.report
	}
	uf, ok := uploadForm(parseForms(string(access.body)))
	if access.code != 200 || !ok {
		r.add("R3", "upload_authenticated", "review_required", fmt.Sprintf("HTTP %d; authenticated multipart upload form not verified", access.code), access)
		return r.report
	}
	action, e := resolveAction(r.base, uploadPath, uf.Action)
	if e != nil {
		r.add("R3", "upload_authenticated", "review_required", "form action rejected: "+e.Error(), access)
		return r.report
	}
	r.add("R3", "upload_authenticated", "passed_scoped", "authenticated multipart form observed; no upload performed yet", access)
	if !upload {
		r.report.Pending = append(r.report.Pending, "Use -upload-test only after reviewing upload action; tiny PNG positive and inert mismatched-extension controls are opt-in.")
		return r.report
	}
	if r.requireValidatedLevel {
		if !r.ensureValidatedUploadLevel(ctx, access) {
			r.report.Pending = append(r.report.Pending, "Upload checks blocked: effective validated security level could not be independently confirmed.")
			return r.report
		}
		// Re-fetch the form after changing the server-side security policy;
		// any hidden fields, CSRF controls, or destinations may have changed.
		fresh, fetchErr := r.request(ctx, "GET", uploadPath, "", nil)
		if fetchErr != nil || fresh.code != 200 {
			r.add("R3", "validated_upload_form", "review_required", "updated upload form unavailable after level verification; no files sent", fresh)
			return r.report
		}
		effectiveLevel, seen := securityLevel(fresh.body)
		refreshedForm, formOK := uploadForm(parseForms(string(fresh.body)))
		if !seen || !validatedLevel(effectiveLevel) || !formOK || !hasUploadSubmit(refreshedForm) || refreshedForm.FileField != "filename" {
			r.add("R3", "validated_upload_form", "review_required", "validated security level and multipart form not independently confirmed; no files sent", fresh)
			return r.report
		}
		newAction, actionErr := resolveAction(r.base, uploadPath, refreshedForm.Action)
		if actionErr != nil {
			r.add("R3", "validated_upload_form", "review_required", "updated form action outside approved scope; no files sent", fresh)
			return r.report
		}
		uf, action = refreshedForm, newAction
		r.add("R3", "validated_upload_form", "passed_scoped", "validated-level multipart form re-read; form values withheld", fresh)
	}
	// A valid 1x1 PNG is used as the positive control. The negative control
	// retains the same harmless PNG data and MIME type, changing only the
	// extension; this isolates extension policy from file-content behavior.
	pngData, decodeErr := base64.StdEncoding.DecodeString("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGNgYGAAAAAEAAH2FzhVAAAAAElFTkSuQmCC")
	if decodeErr != nil {
		r.report.Pending = append(r.report.Pending, "Internal PNG test fixture could not be decoded; no files submitted.")
		return r.report
	}
	for _, test := range []struct{ name, filename string }{
		{"benign_png_upload", "vulnora-evidence-v09948.png"},
		{"inert_extension_control", "vulnora-evidence-v09948.invalidext"},
	} {
		var buf bytes.Buffer
		w := multipart.NewWriter(&buf)
		for _, p := range uf.Inputs {
			if strings.EqualFold(p["type"], "hidden") {
				// Do not permit caller-controlled upload destinations. The
				// default TEMP_DIRECTORY mode does not require this field.
				if strings.EqualFold(p["name"], "UPLOAD_DIRECTORY") {
					continue
				}
				if e := w.WriteField(p["name"], p["value"]); e != nil {
					r.report.Pending = append(r.report.Pending, "Unable to construct upload form; no further files submitted.")
					return r.report
				}
			}
			if (strings.EqualFold(p["type"], "submit") || strings.EqualFold(p["type"], "button")) && p["name"] != "" {
				if e := w.WriteField(p["name"], p["value"]); e != nil {
					r.report.Pending = append(r.report.Pending, "Unable to construct submit control; no further files submitted.")
					return r.report
				}
			}
		}
		// The Mutillidae PHP handler requires this named submit control.
		// Fail closed if it was not discovered from the actual HTML form.
		if !hasUploadSubmit(uf) || uf.FileField != "filename" {
			r.report.Pending = append(r.report.Pending, "Expected Mutillidae filename and upload submit controls were not present; no files submitted.")
			return r.report
		}
		hdr := make(map[string][]string)
		hdr["Content-Disposition"] = []string{fmt.Sprintf(`form-data; name=%q; filename=%q`, uf.FileField, test.filename)}
		hdr["Content-Type"] = []string{"image/png"}
		part, e := w.CreatePart(hdr)
		if e != nil {
			r.report.Pending = append(r.report.Pending, "Unable to construct PNG upload; no further files submitted.")
			return r.report
		}
		if _, e = part.Write(pngData); e != nil {
			r.report.Pending = append(r.report.Pending, "Unable to write PNG upload; no further files submitted.")
			return r.report
		}
		if e = w.Close(); e != nil {
			r.report.Pending = append(r.report.Pending, "Unable to close multipart upload; no further files submitted.")
			return r.report
		}
		got, e := r.request(ctx, "POST", action, w.FormDataContentType(), &buf)
		if e != nil {
			r.add("R3", test.name, "review_required", "request failed: "+e.Error(), got)
			continue
		}
		status, detail := classifyUploadResponse(got.code, got.body, test.filename)
		r.add("R3", test.name, status, detail, got)
	}

	r.report.Pending = append(r.report.Pending, "Inspect and remove any vulnora-evidence-v09948.png or .invalidext artifacts from the configured PHP temporary destination after testing; no executable content was submitted or fetched.")
	if r.requireValidatedLevel {
		r.report.Pending = append(r.report.Pending, "Security toggle may update the shared Mutillidae database setting; restore the desired application security level after verification.")
	}
	return r.report
}
func main() {
	baseFlag := flag.String("base", "http://192.168.28.130", "authorized Mutillidae XAMPP origin")
	allow := flag.String("allow-host", "", "exact allowed private IPv4 address")
	authorize := flag.Bool("authorize-lab", false, "confirm lab authorization")
	timeout := flag.Duration("timeout", 45*time.Second, "per-request timeout, 1-60s")
	upload := flag.Bool("upload-test", false, "explicitly allow two tiny PNG-data multipart probes after verified login and form inspection")
	output := flag.String("output", "v09948-mutillidae-review.json", "report JSON output")
	flag.Parse()
	if !*authorize || *timeout < time.Second || *timeout > 60*time.Second {
		fmt.Fprintln(os.Stderr, "-authorize-lab and timeout 1s..60s required")
		os.Exit(2)
	}
	base, e := validateOrigin(*baseFlag, *allow)
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(2)
	}
	r := newRunner(base, *timeout)
	r.requireValidatedLevel = *upload
	report := r.perform(context.Background(), os.Getenv("VULNORA_MUT_USER"), os.Getenv("VULNORA_MUT_PASSWORD"), *upload)
	b, e := json.MarshalIndent(report, "", "  ")
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	if e = os.WriteFile(*output, append(b, '\n'), 0600); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	for _, c := range report.Checks {
		fmt.Printf("%s %s: %s (HTTP %d; %dms)\n", c.Area, c.Name, c.Status, c.HTTPStatus, c.DurationMS)
	}
	fmt.Printf("v0.99.48 Mutillidae: %s (%d bounded requests); %s\n", report.Decision, report.Requests, *output)
}
