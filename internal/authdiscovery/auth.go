package authdiscovery

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
)

// The v0.56 authenticated crawler is deliberately limited to explicit HTTP
// private-IP laboratory targets. It is discovery-only and never invokes probes.
type Options struct {
	Target, LoginURL, VerifyURL, UsernameEnv, PasswordEnv string
	MaxPages                                              int
	Timeout                                               time.Duration
	Authorized                                            bool
	SQLCheck                                              *SQLCheckOptions
	SecurityLevel, SecurityVerifyURL                      string
}

// SQLCheckOptions requests an explicitly approved, read-only GET differential.
// It never runs during normal auth-discover, even when the caller has authorized login.
type SQLCheckOptions struct {
	Endpoint    string
	Parameter   string
	ReferenceID string
	MissingID   string
	// RecordPattern is a bounded RE2 expression with one or more capture groups.
	// Only captured result fields are compared; full responses stay private.
	RecordPattern string
	Strategies    []SQLStrategy
	TrueInput     string // prevalidated strategy input, never included in report
	FalseInput    string // prevalidated strategy input, never included in report
	Approved      bool
}
type SecurityAssessment struct {
	Requested   string `json:"requested"`
	Outcome     string `json:"outcome"`
	Reason      string `json:"reason"`
	VerifiedURL string `json:"verified_url,omitempty"`
	HTTPStatus  int    `json:"http_status,omitempty"`
}
type SQLAssessment struct {
	Endpoint          string              `json:"endpoint"`
	Parameter         string              `json:"parameter"`
	Outcome           string              `json:"outcome"`
	Reason            string              `json:"reason"`
	Requests          int                 `json:"requests"`
	HTTPStatuses      []int               `json:"http_statuses"`
	BodySHA256        []string            `json:"body_sha256"`
	EvidenceOperation string              `json:"evidence_operation"`
	EvidenceScope     string              `json:"evidence_scope"`
	FormSubmitField   string              `json:"form_submit_field,omitempty"`
	RedirectDetected  bool                `json:"redirect_detected,omitempty"`
	ResponsePaths     []string            `json:"response_paths,omitempty"`
	SemanticEvidence  *SemanticEvidence   `json:"semantic_evidence,omitempty"`
	StrategyResults   []SQLStrategyResult `json:"strategy_results,omitempty"`
	SelectedStrategy  string              `json:"selected_strategy,omitempty"`
}
type Form struct {
	Page        string   `json:"page"`
	Action      string   `json:"action"`
	Method      string   `json:"method"`
	Fields      []string `json:"fields"`
	submitName  string
	submitValue string
}
type Endpoint struct {
	URL        string   `json:"url"`
	Parameters []string `json:"parameters"`
}
type Result struct {
	Status             string              `json:"status"`
	Scope              string              `json:"scope"`
	CheckedURLs        []string            `json:"checked_urls"`
	Endpoints          []Endpoint          `json:"endpoints"`
	Target             string              `json:"target"`
	AuthStatus         string              `json:"auth_status"`
	Authenticated      bool                `json:"authenticated"`
	VerifiedURL        string              `json:"verified_url,omitempty"`
	Pages              []string            `json:"pages"`
	Forms              []Form              `json:"forms"`
	Requests           int                 `json:"requests"`
	SkippedNonHTML     int                 `json:"skipped_non_html"`
	SQLAssessment      *SQLAssessment      `json:"sql_assessment,omitempty"`
	SecurityAssessment *SecurityAssessment `json:"security_assessment,omitempty"`
	Note               string              `json:"note"`
}

var formRe = regexp.MustCompile(`(?is)<form\b([^>]*)>(.*?)</form\s*>`)
var inputRe = regexp.MustCompile(`(?is)<input\b([^>]*)>`)
var attrRe = regexp.MustCompile(`(?is)([a-z][a-z0-9_-]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
var hrefRe = regexp.MustCompile(`(?is)<a\b[^>]*\bhref\s*=\s*(?:"([^"#]*)"|'([^'#]*)')`)

func attrs(s string) map[string]string {
	m := map[string]string{}
	for _, a := range attrRe.FindAllStringSubmatch(s, -1) {
		m[strings.ToLower(a[1])] = html.UnescapeString(a[2] + a[3] + a[4])
	}
	return m
}
func parseURL(raw string) (*url.URL, error) {
	u, e := url.Parse(raw)
	if e != nil || u == nil || u.Scheme != "http" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("URL must be a plain HTTP URL without credentials, query or fragment")
	}

	ip := net.ParseIP(u.Hostname())
	if ip == nil || ip.To4() == nil || !(ip.IsPrivate() || ip.IsLoopback()) {
		return nil, errors.New("target must be an explicit private IPv4 laboratory address")
	}
	if !ip.IsLoopback() && u.Port() != "" && u.Port() != "80" && u.Port() != "8080" {
		return nil, errors.New("private-network lab targets must use port 80 or 8080")
	}
	return u, nil
}
func inScope(target, candidate *url.URL) bool {
	return candidate != nil && candidate.Scheme == target.Scheme && candidate.Host == target.Host && strings.HasPrefix(candidate.EscapedPath(), target.EscapedPath()) && candidate.RawQuery == "" && candidate.Fragment == "" && candidate.User == nil
}
func resolve(page *url.URL, raw string) *url.URL {
	u, e := url.Parse(strings.TrimSpace(raw))
	if e != nil || u == nil {
		return nil
	}
	return page.ResolveReference(u)
}
func htmlPage(r *http.Response) bool {
	return strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "text/html") || strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "application/xhtml")
}
func read(r *http.Response) (string, error) {
	defer r.Body.Close()
	b, e := io.ReadAll(io.LimitReader(r.Body, 128*1024+1))
	if e != nil {
		return "", e
	}
	if len(b) > 128*1024 {
		return "", errors.New("HTML response exceeded 128 KiB limit")
	}
	return string(b), nil
}
func extractForms(page *url.URL, body string, scope *url.URL) []Form {
	out := []Form{}
	for _, f := range formRe.FindAllStringSubmatch(body, -1) {
		a := attrs(f[1])
		dest := resolve(page, a["action"])
		if a["action"] == "" {
			dest = page
		}
		if !inScope(scope, dest) {
			continue
		}
		method := strings.ToUpper(a["method"])
		if method == "" {
			method = "GET"
		}
		fields := []string{}
		submitName, submitValue := "", ""
		seen := map[string]bool{}
		for _, i := range inputRe.FindAllStringSubmatch(f[2], -1) {
			a := attrs(i[1])
			n := a["name"]
			if strings.EqualFold(a["type"], "submit") && n != "" {
				// Multiple submit controls have ambiguous semantics: reject at binding.
				if submitName != "" {
					submitName = "!ambiguous!"
				} else {
					submitName, submitValue = n, a["value"]
				}
			}
			if n != "" && !seen[n] {
				seen[n] = true
				fields = append(fields, n)
			}
		}
		sort.Strings(fields)
		out = append(out, Form{Page: page.String(), Action: dest.String(), Method: method, Fields: fields, submitName: submitName, submitValue: submitValue})
	}
	return out
}
func loginData(page *url.URL, body string, login *url.URL, username, password string) (url.Values, error) {
	matches := 0
	var payload url.Values
	for _, f := range formRe.FindAllStringSubmatch(body, -1) {
		a := attrs(f[1])
		if !strings.EqualFold(a["method"], "post") {
			continue
		}
		action := login
		if a["action"] != "" {
			action = resolve(page, a["action"])
		}
		if action == nil || action.String() != login.String() {
			continue
		}
		if enc := strings.ToLower(a["enctype"]); enc != "" && enc != "application/x-www-form-urlencoded" {
			return nil, errors.New("login form encoding unsupported")
		}
		vals := url.Values{}
		foundUser, foundPass := false, false
		for _, i := range inputRe.FindAllStringSubmatch(f[2], -1) {
			attributes := attrs(i[1])
			name := attributes["name"]
			if name == "" {
				continue
			}
			if len(name) > 128 || len(attributes["value"]) > 512 || len(vals) >= 32 {
				return nil, errors.New("login form limits exceeded")
			}
			if _, exists := vals[name]; exists {
				return nil, errors.New("duplicate login input")
			}
			typ := strings.ToLower(attributes["type"])
			switch typ {
			case "hidden", "text", "password", "submit", "":
			default:
				return nil, fmt.Errorf("unsupported login input type %q", typ)
			}
			switch name {
			case "username":
				vals.Set(name, username)
				foundUser = true
			case "password":
				vals.Set(name, password)
				foundPass = true
			default:
				vals.Set(name, attributes["value"])
			}
		}
		if !foundUser || !foundPass {
			continue
		}
		matches++
		payload = vals
	}
	if matches != 1 {
		return nil, fmt.Errorf("expected exactly one matching username/password POST form, found %d", matches)
	}
	return payload, nil
}
func Run(ctx context.Context, opt Options) (Result, error) {
	result := Result{Target: opt.Target, Scope: "path", AuthStatus: "not_attempted", Pages: []string{}, Forms: []Form{}, Note: "Authenticated discovery only; no vulnerability probes or form submissions after login. No secrets or cookies stored."}
	if opt.SecurityLevel != "" && (opt.SecurityLevel != "low" || opt.SQLCheck == nil || !opt.SQLCheck.Approved) {
		return result, errors.New("security-level override requires -security-level low with a separately approved active lab SQL check")
	}
	if opt.SQLCheck != nil && !opt.SQLCheck.Approved {
		return result, errors.New("authenticated SQL verification requires separate -active approval")
	}
	if !opt.Authorized {
		return result, errors.New("auth-discover requires -authorize-lab")
	}
	target, e := parseURL(opt.Target)
	if e != nil {
		return result, e
	}
	login, e := parseURL(opt.LoginURL)
	if e != nil {
		return result, e
	}
	verify, e := parseURL(opt.VerifyURL)
	if e != nil {
		return result, e
	}
	if !inScope(target, login) || !inScope(target, verify) {
		return result, errors.New("login and verification URLs must be within the authorized target path")
	}
	if opt.UsernameEnv == "" || opt.PasswordEnv == "" {
		return result, errors.New("environment variable names for credentials are required")
	}
	username := os.Getenv(opt.UsernameEnv)
	password := os.Getenv(opt.PasswordEnv)
	if username == "" || password == "" {
		return result, errors.New("credential environment variables must be set")
	}
	if len(username) > 256 || len(password) > 256 {
		return result, errors.New("credentials exceed length limit")
	}
	if opt.MaxPages <= 0 {
		opt.MaxPages = 10
	}
	if opt.MaxPages > 20 {
		return result, errors.New("maximum allowed pages is 20")
	}
	if opt.Timeout <= 0 {
		opt.Timeout = 5 * time.Second
	}
	if opt.Timeout > 15*time.Second {
		return result, errors.New("timeout must not exceed 15s")
	}
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Timeout: opt.Timeout, Jar: jar, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("redirect limit exceeded")
		}
		if !inScope(target, req.URL) {
			return errors.New("redirect leaves approved scope")
		}
		return nil
	}}
	fetch := func(u *url.URL) (*http.Response, string, error) {
		r, e := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if e != nil {
			return nil, "", e
		}
		resp, e := client.Do(r)
		result.Requests++
		if e != nil {
			return nil, "", e
		}
		if !inScope(target, resp.Request.URL) {
			resp.Body.Close()
			return nil, "", errors.New("response leaves scope")
		}
		if !htmlPage(resp) {
			resp.Body.Close()
			return nil, "", errors.New("expected HTML response")
		}
		body, e := read(resp)
		return resp, body, e
	}
	lr, lb, e := fetch(login)
	if e != nil {
		return result, fmt.Errorf("login page: %w", e)
	}
	if lr.StatusCode != 200 {
		return result, fmt.Errorf("login page returned HTTP %d", lr.StatusCode)
	}
	payload, e := loginData(lr.Request.URL, lb, login, username, password)
	if e != nil {
		return result, e
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, login.String(), strings.NewReader(payload.Encode()))
	if e != nil {
		return result, e
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postResp, e := client.Do(req)
	result.Requests++
	if e != nil {
		return result, fmt.Errorf("login submission: %w", e)
	}
	_, e = io.Copy(io.Discard, io.LimitReader(postResp.Body, 128*1024))
	postResp.Body.Close()
	if e != nil {
		return result, e
	}
	if !inScope(target, postResp.Request.URL) {
		return result, errors.New("post-login redirect left approved scope")
	}
	vr, vb, e := fetch(verify)
	if e != nil {
		return result, fmt.Errorf("authenticated verification: %w", e)
	}
	if vr.StatusCode != 200 || strings.HasSuffix(strings.ToLower(vr.Request.URL.Path), "/login.php") || strings.Contains(strings.ToLower(vb), `name="password"`) && strings.Contains(strings.ToLower(vb), `name="username"`) {
		result.AuthStatus = "login_unverified"
		return result, errors.New("login could not be verified via authenticated page")
	}
	result.Authenticated = true
	result.AuthStatus = "authenticated_verified"
	result.VerifiedURL = vr.Request.URL.String()
	queue := []*url.URL{vr.Request.URL}
	seen := map[string]bool{}
	for len(queue) > 0 && len(result.Pages) < opt.MaxPages && result.Requests < opt.MaxPages+8 {
		u := queue[0]
		queue = queue[1:]
		if seen[u.String()] || !inScope(target, u) {
			continue
		}
		seen[u.String()] = true
		low := strings.ToLower(u.Path)
		if strings.HasSuffix(low, "/logout.php") || strings.HasSuffix(low, "/setup.php") || strings.HasSuffix(low, "/security.php") {
			continue
		}
		if ext := strings.ToLower(low); strings.HasSuffix(ext, ".css") || strings.HasSuffix(ext, ".js") || strings.HasSuffix(ext, ".png") || strings.HasSuffix(ext, ".jpg") || strings.HasSuffix(ext, ".gif") || strings.HasSuffix(ext, ".ico") {
			result.SkippedNonHTML++
			continue
		}
		var page *http.Response
		var body string
		if u.String() == vr.Request.URL.String() {
			page = vr
			body = vb
		} else {
			page, body, e = fetch(u)
			if e != nil {
				continue
			}
		}
		if page.StatusCode != 200 || strings.HasSuffix(strings.ToLower(page.Request.URL.Path), "/login.php") {
			continue
		}
		result.Pages = append(result.Pages, u.String())
		result.CheckedURLs = append(result.CheckedURLs, u.String())
		result.Endpoints = append(result.Endpoints, Endpoint{URL: u.String(), Parameters: []string{}})
		result.Forms = append(result.Forms, extractForms(u, body, target)...)
		for _, match := range hrefRe.FindAllStringSubmatch(body, -1) {
			raw := match[1] + match[2]
			ref := resolve(u, html.UnescapeString(raw))
			if ref == nil || !inScope(target, ref) || ref.RawQuery != "" {
				continue
			}
			lower := strings.ToLower(ref.Path)
			if strings.HasSuffix(lower, "/logout.php") || strings.HasSuffix(lower, "/setup.php") || strings.HasSuffix(lower, "/security.php") {
				continue
			}
			if !seen[ref.String()] {
				queue = append(queue, ref)
			}
		}
	}
	if opt.SQLCheck != nil && opt.SecurityLevel != "" {
		security, err := verifySecurityLevel(ctx, client, target, opt.SecurityVerifyURL, opt.SecurityLevel, &result.Requests)
		if err != nil {
			return result, err
		}
		result.SecurityAssessment = &security
		if security.Outcome != "verified" {
			result.SQLAssessment = &SQLAssessment{Endpoint: opt.SQLCheck.Endpoint, Parameter: opt.SQLCheck.Parameter, Outcome: "inconclusive", Reason: "SQL checks not run because requested security level could not be independently verified", EvidenceOperation: "verify.authenticated_sql_boolean", EvidenceScope: "read_only_boolean_differential"}
			result.Note = "Authenticated discovery and approved security-setting attempt; security verification was inconclusive, so no SQL probes were sent. Secret values were not stored."
			result.Status = "completed"
			return result, nil
		}
	}
	if opt.SQLCheck != nil {
		assessment, err := assessSQL(ctx, client, target, opt.SQLCheck, result.Forms, &result.Requests)
		if err != nil {
			return result, err
		}
		result.SQLAssessment = &assessment
		result.Note = "Authenticated discovery with a separately approved security-setting POST when requested, followed by bounded read-only SQL differential; no secret values, cookies, response bodies or submitted values are stored."
	}
	result.Status = "completed"
	return result, nil
}
func Write(path string, r Result) error {
	b, e := json.MarshalIndent(r, "", "  ")
	if e != nil {
		return e
	}
	return os.WriteFile(path, append(b, '\n'), 0600)
}

// assessSQL uses four bounded GET requests and requires an exact discovered GET
// form binding. This operation cannot change passwords, upload files or submit forms.
func assessSQL(ctx context.Context, client *http.Client, scope *url.URL, cfg *SQLCheckOptions, forms []Form, requests *int) (SQLAssessment, error) {
	if len(cfg.Strategies) == 0 {
		return assessSQLPair(ctx, client, scope, cfg, forms, requests)
	}
	// Every strategy is an allowlisted, read-only four-control sequence.
	// Never try another strategy after a redirect, failed request, or session failure.
	combined := SQLAssessment{Endpoint: cfg.Endpoint, Parameter: cfg.Parameter, Outcome: "inconclusive", EvidenceOperation: "verify.authenticated_sql_boolean", EvidenceScope: "read_only_boolean_differential"}
	for _, strategy := range cfg.Strategies {
		trueInput, falseInput, err := strategy.inputs(cfg.ReferenceID)
		if err != nil {
			return combined, err
		}
		pair := *cfg
		pair.Strategies = nil
		pair.TrueInput, pair.FalseInput = trueInput, falseInput
		result, err := assessSQLPair(ctx, client, scope, &pair, forms, requests)
		if err != nil {
			return combined, err
		}
		combined.Requests += result.Requests
		combined.HTTPStatuses = append(combined.HTTPStatuses, result.HTTPStatuses...)
		combined.BodySHA256 = append(combined.BodySHA256, result.BodySHA256...)
		combined.ResponsePaths = append(combined.ResponsePaths, result.ResponsePaths...)
		combined.FormSubmitField = result.FormSubmitField
		combined.StrategyResults = append(combined.StrategyResults, SQLStrategyResult{
			Name: strategy.Name, Outcome: result.Outcome, Reason: result.Reason,
			Requests: result.Requests, SemanticEvidence: result.SemanticEvidence,
		})
		if result.RedirectDetected || result.Requests != 4 || len(result.HTTPStatuses) != 4 || len(result.BodySHA256) != 4 {
			combined.RedirectDetected = result.RedirectDetected
			combined.Reason = "verification stopped after incomplete or redirected strategy: " + strategy.Name
			return combined, nil
		}
		if result.Outcome == "semantic_differential_observed" || result.Outcome == "differential_observed" {
			// The OR diagnostic may broaden a query and does not have a reliable false control.
			if strategy.Name != "string_or_comment_diagnostic" {
				combined.Outcome, combined.Reason = result.Outcome, result.Reason
				combined.SemanticEvidence = result.SemanticEvidence
				combined.SelectedStrategy = strategy.Name
				return combined, nil
			}
		}
	}
	combined.Reason = "no approved strategy established a consistent known/true versus missing/false control relationship"
	return combined, nil
}

func assessSQLPair(ctx context.Context, client *http.Client, scope *url.URL, cfg *SQLCheckOptions, forms []Form, requests *int) (SQLAssessment, error) {
	out := SQLAssessment{Endpoint: cfg.Endpoint, Parameter: cfg.Parameter, Outcome: "inconclusive", EvidenceOperation: "verify.authenticated_sql_boolean", EvidenceScope: "read_only_boolean_differential"}
	if !cfg.Approved {
		return out, errors.New("separate active assessment authorization required")
	}
	endpoint, err := parseURL(cfg.Endpoint)
	if err != nil || !inScope(scope, endpoint) {
		return out, errors.New("SQL check endpoint must be approved private-lab URL within target path")
	}
	ident := regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,31}$`)
	digits := regexp.MustCompile(`^[0-9]{1,6}$`)
	if !ident.MatchString(cfg.Parameter) || !digits.MatchString(cfg.ReferenceID) || !digits.MatchString(cfg.MissingID) || cfg.ReferenceID == cfg.MissingID {
		return out, errors.New("SQL check requires a simple named GET parameter and two distinct bounded numeric controls")
	}
	found := false
	var selectedForm *Form
	for i := range forms {
		form := &forms[i]
		if form.Method != "GET" || form.Action != endpoint.String() {
			continue
		}
		for _, field := range form.Fields {
			if field == cfg.Parameter {
				if found {
					return out, errors.New("multiple GET forms match the approved SQL parameter")
				}
				found = true
				selectedForm = form
			}
		}
	}
	if !found {
		return out, errors.New("SQL check parameter was not observed in an authenticated GET form at the exact approved endpoint")
	}
	if selectedForm.submitName == "!ambiguous!" {
		return out, errors.New("ambiguous submit controls in selected GET form")
	}
	if selectedForm.submitName == cfg.Parameter {
		return out, errors.New("submit control conflicts with tested parameter")
	}
	out.FormSubmitField = selectedForm.submitName
	// Prevent following a login redirect and mistaking its final HTTP 200 for valid evidence.
	probeClient := *client
	probeClient.CheckRedirect = func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }
	trueInput, falseInput := cfg.TrueInput, cfg.FalseInput
	if trueInput == "" && falseInput == "" {
		trueInput, falseInput = cfg.ReferenceID+" AND 1=1", cfg.ReferenceID+" AND 1=2"
	}
	vals := []string{cfg.ReferenceID, trueInput, falseInput, cfg.MissingID}
	bodies := make([]string, 0, 4)
	out.HTTPStatuses = []int{}
	out.BodySHA256 = []string{}
	for _, val := range vals {
		u := *endpoint
		params := url.Values{}
		params.Set(cfg.Parameter, val)
		if selectedForm.submitName != "" {
			params.Set(selectedForm.submitName, selectedForm.submitValue)
		}
		u.RawQuery = params.Encode()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return out, err
		}
		resp, err := probeClient.Do(req)
		*requests = *requests + 1
		out.Requests++
		if err != nil {
			out.Reason = "request failed or redirected out of scope"
			return out, nil
		}
		out.HTTPStatuses = append(out.HTTPStatuses, resp.StatusCode)
		out.ResponsePaths = append(out.ResponsePaths, resp.Request.URL.EscapedPath())
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			out.RedirectDetected = true
			resp.Body.Close()
			out.Reason = "verification request redirected; authentication or endpoint processing unverified"
			return out, nil
		}
		if !inScope(scope, &url.URL{Scheme: resp.Request.URL.Scheme, Host: resp.Request.URL.Host, Path: resp.Request.URL.Path}) || strings.HasSuffix(strings.ToLower(resp.Request.URL.Path), "/login.php") {
			resp.Body.Close()
			out.Reason = "session expired or redirected to login"
			return out, nil
		}
		if !htmlPage(resp) {
			resp.Body.Close()
			out.Reason = "unexpected non-HTML response"
			return out, nil
		}
		body, err := read(resp)
		if err != nil {
			out.Reason = "unexpected response type or exceeded response limit"
			return out, nil
		}
		// Reject an HTTP 200 that serves the login form instead of the SQL handler.
		loginFields := false
		for _, f := range formRe.FindAllStringSubmatch(body, -1) {
			fields := map[string]bool{}
			for _, in := range inputRe.FindAllStringSubmatch(f[2], -1) {
				fields[attrs(in[1])["name"]] = true
			}
			if fields["username"] && fields["password"] {
				loginFields = true
			}
		}
		if loginFields {
			out.Reason = "login form returned instead of SQL result; session not verified for this request"
			return out, nil
		}
		digest := sha256.Sum256([]byte(body))
		out.BodySHA256 = append(out.BodySHA256, hex.EncodeToString(digest[:]))
		bodies = append(bodies, strings.TrimSpace(body))
		if resp.StatusCode != 200 {
			out.Reason = "one or more controls did not return HTTP 200"
			return out, nil
		}
	}
	if cfg.RecordPattern != "" {
		evidence, err := EvaluateSemanticRecords(bodies, cfg.RecordPattern)
		if err != nil {
			out.Reason = "semantic result rule invalid: " + err.Error()
			return out, nil
		}
		out.SemanticEvidence = &evidence
		if evidence.ControlRelationshipVerified {
			out.Outcome = "semantic_differential_observed"
			out.Reason = "stable extracted result records matched known/true and missing/false controls; consistent with boolean behavior, not standalone proof of SQL injection"
		} else {
			out.Reason = "extracted result records did not establish the required known/true versus missing/false controls"
		}
		return out, nil
	}
	if bodies[0] == bodies[1] && bodies[2] == bodies[3] && bodies[0] != bodies[2] {
		out.Outcome = "differential_observed"
		out.Reason = "baseline and true predicate matched; false predicate matched missing-row control; both groups differ. This establishes a response differential consistent with boolean behavior, not independently confirmed SQL injection or data extraction."
	} else {
		out.Reason = "the four responses did not establish a stable true/false differential; no vulnerability conclusion"
	}
	return out, nil
}

// verifySecurityLevel changes the DVWA lab setting by submitting the actual
// authenticated settings form, then independently checks the resulting page.
// A cookie override alone is never accepted as proof of effective security.
func verifySecurityLevel(ctx context.Context, client *http.Client, scope *url.URL, raw, level string, requests *int) (SecurityAssessment, error) {
	out := SecurityAssessment{Requested: level, Outcome: "unverified", Reason: "security settings could not be independently verified"}
	if level != "low" {
		return out, errors.New("only the explicitly approved Low level is supported")
	}
	if raw == "" {
		raw = scope.ResolveReference(&url.URL{Path: "security.php"}).String()
	}
	page, err := parseURL(raw)
	if err != nil || !inScope(scope, page) || !strings.HasSuffix(strings.ToLower(page.Path), "/security.php") {
		return out, errors.New("security settings URL must be the approved DVWA security.php within scope")
	}
	out.VerifiedURL = page.String()
	noRedirect := *client
	noRedirect.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	getPage := func() (string, int, error) {
		req, e := http.NewRequestWithContext(ctx, http.MethodGet, page.String(), nil)
		if e != nil {
			return "", 0, e
		}
		resp, e := noRedirect.Do(req)
		*requests++
		if e != nil {
			return "", 0, e
		}
		if resp.StatusCode != 200 || !htmlPage(resp) {
			resp.Body.Close()
			return "", resp.StatusCode, nil
		}
		body, e := read(resp)
		return body, resp.StatusCode, e
	}
	body, status, err := getPage()
	out.HTTPStatus = status
	if err != nil || status != 200 || isLoginForm(body) {
		out.Reason = "authenticated settings page unavailable or redirected to login"
		return out, nil
	}
	action, payload, err := securityFormSubmission(page, body, scope)
	if err != nil {
		out.Reason = "security form cannot be safely selected: " + err.Error()
		return out, nil
	}
	// A single approved, scoped POST. Never follow a redirect or replay POST.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, action.String(), strings.NewReader(payload.Encode()))
	if err != nil {
		return out, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := noRedirect.Do(req)
	*requests++
	if err != nil {
		out.Reason = "security form submission failed"
		return out, nil
	}
	_, err = io.Copy(io.Discard, io.LimitReader(resp.Body, 128*1024))
	resp.Body.Close()
	if err != nil {
		out.Reason = "security form response unreadable"
		return out, nil
	}
	if resp.StatusCode != 200 && resp.StatusCode != 302 && resp.StatusCode != 303 {
		out.Reason = fmt.Sprintf("security form returned HTTP %d", resp.StatusCode)
		return out, nil
	}
	if loc := resp.Header.Get("Location"); loc != "" {
		dest := resolve(action, loc)
		if !inScope(scope, dest) {
			out.Reason = "security form redirected outside approved scope"
			return out, nil
		}
	}
	verifiedBody, verifiedStatus, err := getPage()
	out.HTTPStatus = verifiedStatus
	if err != nil || verifiedStatus != 200 || isLoginForm(verifiedBody) {
		out.Reason = "security level cannot be verified after form submission"
		return out, nil
	}
	if !securityPageConfirmsLow(verifiedBody) {
		out.Reason = "authenticated security page did not unambiguously confirm Low after form submission"
		return out, nil
	}
	out.Outcome = "verified"
	out.Reason = "approved authenticated settings POST completed; fresh security page explicitly confirms Low"
	return out, nil
}

var selectRe = regexp.MustCompile(`(?is)<select\b([^>]*)>(.*?)</select\s*>`)

func securityFormSubmission(page *url.URL, body string, scope *url.URL) (*url.URL, url.Values, error) {
	var selected *url.URL
	var values url.Values
	found := 0
	for _, f := range formRe.FindAllStringSubmatch(body, -1) {
		a := attrs(f[1])
		if !strings.EqualFold(a["method"], "post") {
			continue
		}
		if enc := strings.ToLower(a["enctype"]); enc != "" && enc != "application/x-www-form-urlencoded" {
			continue
		}
		action := page
		if a["action"] != "" {
			action = resolve(page, a["action"])
		}
		if !inScope(scope, action) || !strings.HasSuffix(strings.ToLower(action.Path), "/security.php") {
			continue
		}
		matches := 0
		for _, sel := range selectRe.FindAllStringSubmatch(f[2], -1) {
			at := attrs(sel[1])
			if at["name"] != "security" {
				continue
			}
			hasLow := false
			for _, option := range securitySelectRe.FindAllStringSubmatch(sel[2], -1) {
				if strings.EqualFold(attrs(option[1])["value"], "low") {
					hasLow = true
				}
			}
			if hasLow {
				matches++
			}
		}
		if matches != 1 {
			continue
		}
		vals := url.Values{"security": {"low"}}
		supported := true
		submitCount := 0
		for _, in := range inputRe.FindAllStringSubmatch(f[2], -1) {
			at := attrs(in[1])
			name := at["name"]
			if name == "" {
				continue
			}
			if len(name) > 128 || len(at["value"]) > 512 || len(vals) > 24 || name == "security" {
				supported = false
				break
			}
			switch strings.ToLower(at["type"]) {
			case "hidden":
				vals.Set(name, at["value"])
			case "submit":
				submitCount++
				vals.Set(name, at["value"])
			default:
				supported = false
			}
		}
		if !supported || submitCount > 1 {
			continue
		}
		found++
		selected = action
		values = vals
	}
	if found != 1 {
		return nil, nil, fmt.Errorf("expected exactly one supported POST security form, found %d", found)
	}
	return selected, values, nil
}
func isLoginForm(body string) bool {
	for _, f := range formRe.FindAllStringSubmatch(body, -1) {
		fields := map[string]bool{}
		for _, in := range inputRe.FindAllStringSubmatch(f[2], -1) {
			fields[attrs(in[1])["name"]] = true
		}
		if fields["username"] && fields["password"] {
			return true
		}
	}
	return false
}

var securityLowText = regexp.MustCompile(`(?is)security\s+level\s*(?:(?::|is|=)\s*(?:currently\s*:?\s*)?|currently\s*:?\s*)(?:<[^>]+>\s*)*low\b`)
var securitySelectRe = regexp.MustCompile(`(?is)<option\b([^>]*)>(.*?)</option\s*>`)

func securityPageConfirmsLow(body string) bool {
	if regexp.MustCompile(`(?is)security\s+level\s*(?:(?::|is|=)\s*(?:currently\s*:?\s*)?|currently\s*:?\s*)(?:<[^>]+>\s*)*(?:high|medium|impossible)\b`).MatchString(body) {
		return false
	}
	if securityLowText.MatchString(body) {
		return true
	}
	for _, m := range securitySelectRe.FindAllStringSubmatch(body, -1) {
		attr := attrs(m[1])
		_, selected := attr["selected"]
		if strings.EqualFold(attr["value"], "low") && (selected || strings.Contains(strings.ToLower(m[1]), "selected")) {
			return true
		}
	}
	return false
}

// LowSecurityFormForWorkflow reuses the conservative DVWA security-form parser
// for first-class workflows. Neither credentials nor form values are exported.
func LowSecurityFormForWorkflow(pageURL, body, approvedRoot string) (string, string, error) {
	page, err := parseURL(pageURL)
	if err != nil {
		return "", "", err
	}
	root, err := parseURL(approvedRoot)
	if err != nil {
		return "", "", err
	}
	action, values, err := securityFormSubmission(page, body, root)
	if err != nil {
		return "", "", err
	}
	return action.String(), values.Encode(), nil
}

// LowSecurityPageVerified checks the authenticated settings page, not a cookie.
func LowSecurityPageVerified(body string) bool { return securityPageConfirmsLow(body) }
