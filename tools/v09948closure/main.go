// v09948closure reconciles scoped evidence and optionally probes an operator-owned
// localhost PHP application. No exploit payloads, secrets or response bodies are exported.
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
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type area struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Confirmed  int      `json:"confirmed"`
	Negative   int      `json:"negative_controls"`
	Historical string   `json:"historical_status"`
	Acceptance string   `json:"acceptance"`
	Checks     []string `json:"verified_controls"`
	Missing    []string `json:"missing"`
}
type audit struct {
	Areas []struct {
		ID         string `json:"id"`
		Name       string `json:"name"`
		Confirmed  int    `json:"confirmed"`
		Negative   int    `json:"negative_controls"`
		Historical string `json:"historical_status"`
	} `json:"areas"`
}
type check struct {
	ID     string `json:"id"`
	Area   string `json:"area"`
	Status string `json:"status"`
}
type apps struct {
	Checks   []check `json:"checks"`
	Decision string  `json:"decision"`
}
type ext struct {
	R2Checks    int `json:"r2_scoped_checks"`
	Deployments []struct {
		Name   string `json:"name"`
		Status string `json:"status"`
	} `json:"deployments"`
}
type probeSpec struct {
	Base               string `json:"base"`
	ID                 string `json:"id"`
	GetPath            string `json:"get_path"`
	GetStatus          int    `json:"get_status"`
	GetMarker          string `json:"get_marker"`
	LoginPath          string `json:"login_path"`
	LoginUserField     string `json:"login_user_field"`
	LoginPasswordField string `json:"login_password_field"`
	LoginStatus        int    `json:"login_status"`
	LoginMarker        string `json:"login_marker"`
	AuthGetPath        string `json:"auth_get_path"`
	AuthGetStatus      int    `json:"auth_get_status"`
	AuthGetMarker      string `json:"auth_get_marker"`
	PostPath           string `json:"post_path"`
	PostField          string `json:"post_field"`
	PostStatus         int    `json:"post_status"`
	PostMarker         string `json:"post_marker"`
}
type probeResult struct {
	ID             string   `json:"id"`
	Target         string   `json:"target"`
	Checks         []string `json:"checks"`
	Requests       int      `json:"requests"`
	Status         string   `json:"status"`
	EvidenceSHA256 string   `json:"evidence_sha256"`
	Limitations    []string `json:"limitations"`
}
type report struct {
	SchemaVersion int               `json:"schema_version"`
	Decision      string            `json:"decision"`
	InputSHA256   map[string]string `json:"input_sha256"`
	Areas         []area            `json:"areas"`
	Application   *probeResult      `json:"application,omitempty"`
	Pending       []string          `json:"pending"`
}

func load(path string, v any) (string, error) {
	b, e := os.ReadFile(path)
	if e != nil {
		return "", e
	}
	if len(b) > 10<<20 {
		return "", errors.New("input > 10 MiB")
	}
	if e = json.Unmarshal(b, v); e != nil {
		return "", fmt.Errorf("%s: %w", path, e)
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:]), nil
}
func localBase(s string) (string, error) {
	u, e := url.Parse(s)
	if e != nil {
		return "", e
	}
	if u.Scheme != "http" || u.Hostname() != "127.0.0.1" || u.Port() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" && u.Path != "/" {
		return "", errors.New("application target must be explicit http://127.0.0.1:<port>")
	}
	return strings.TrimRight(s, "/"), nil
}
func safePath(p string) error {
	if p == "" || !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.Contains(p, "\\") || strings.ContainsAny(p, "\r\n#") {
		return errors.New("unsafe application path")
	}
	u, e := url.ParseRequestURI(p)
	if e != nil || u.IsAbs() || u.Host != "" || strings.Contains(u.Path, "..") || strings.Contains(strings.ToLower(u.EscapedPath()), "%2e") {
		return errors.New("invalid application path")
	}
	return nil
}
func do(ctx context.Context, c *http.Client, method, target string, form url.Values) (int, bool, error) {
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, e := http.NewRequestWithContext(ctx, method, target, body)
	if e != nil {
		return 0, false, e
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	res, e := c.Do(req)
	if e != nil {
		return 0, false, e
	}
	defer res.Body.Close()
	b, e := io.ReadAll(io.LimitReader(res.Body, 8193))
	if e != nil {
		return 0, false, e
	}
	if len(b) > 8192 {
		return 0, false, errors.New("response > 8192 bytes")
	}
	return res.StatusCode, len(b) > 0, nil
}
func runProbe(ctx context.Context, s probeSpec, authorized bool) (probeResult, error) {
	r := probeResult{ID: s.ID, Status: "review_required", Limitations: []string{"Endpoint assertions are behavioral smoke tests, not vulnerability or exploitability confirmation.", "Operator must independently verify the application and deployment provenance."}}
	if !authorized {
		return r, errors.New("explicit -authorize-app required")
	}
	if s.ID == "" {
		return r, errors.New("application id required")
	}
	base, e := localBase(s.Base)
	if e != nil {
		return r, e
	}
	r.Target = base
	paths := []string{s.GetPath, s.PostPath}
	if s.LoginPath != "" {
		paths = append(paths, s.LoginPath, s.AuthGetPath)
	}
	for _, p := range paths {
		if e = safePath(p); e != nil {
			return r, e
		}
	}
	if s.GetStatus < 100 || s.GetStatus > 599 || s.PostStatus < 100 || s.PostStatus > 599 || s.GetMarker == "" || s.PostMarker == "" || s.PostField == "" {
		return r, errors.New("GET/POST assertions required")
	}
	if s.LoginPath != "" && (s.LoginUserField == "" || s.LoginPasswordField == "" || s.LoginStatus < 100 || s.AuthGetStatus < 100 || s.AuthGetMarker == "") {
		return r, errors.New("complete login and authenticated GET assertions required")
	}
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Timeout: 5 * time.Second, Jar: jar, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	trace := strings.Builder{}
	check := func(id, method, path string, form url.Values, expect int, marker string) error {
		if r.Requests >= 6 {
			return errors.New("request budget exceeded")
		}
		var body io.Reader
		if form != nil {
			body = strings.NewReader(form.Encode())
		}
		req, e := http.NewRequestWithContext(ctx, method, base+path, body)
		if e != nil {
			return e
		}
		if form != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		resp, e := client.Do(req)
		if e != nil {
			return e
		}
		defer resp.Body.Close()
		b, e := io.ReadAll(io.LimitReader(resp.Body, 8193))
		if e != nil {
			return e
		}
		if len(b) > 8192 {
			return errors.New("response > 8192 bytes")
		}
		r.Requests++
		pass := resp.StatusCode == expect && (marker == "" || strings.Contains(string(b), marker))
		state := "failed"
		if pass {
			state = "passed"
		}
		r.Checks = append(r.Checks, id+":"+state)
		fmt.Fprintf(&trace, "%s %s %d %x %t\n", method, path, resp.StatusCode, sha256.Sum256(b), pass)
		return nil
	}
	if e = check("public_get", "GET", s.GetPath, nil, s.GetStatus, s.GetMarker); e != nil {
		return r, e
	}
	if s.LoginPath != "" {
		user := os.Getenv("VULNORA_APP_USER")
		pass := os.Getenv("VULNORA_APP_PASSWORD")
		if user == "" || pass == "" {
			return r, errors.New("set VULNORA_APP_USER and VULNORA_APP_PASSWORD environment variables")
		}
		if e = check("login", "POST", s.LoginPath, url.Values{s.LoginUserField: {user}, s.LoginPasswordField: {pass}}, s.LoginStatus, s.LoginMarker); e != nil {
			return r, e
		}
		if e = check("authenticated_get", "GET", s.AuthGetPath, nil, s.AuthGetStatus, s.AuthGetMarker); e != nil {
			return r, e
		}
	}
	if e = check("form_post", "POST", s.PostPath, url.Values{s.PostField: {"VULNORA_COMPAT_SMOKE_48"}}, s.PostStatus, s.PostMarker); e != nil {
		return r, e
	}
	h := sha256.Sum256([]byte(trace.String()))
	r.EvidenceSHA256 = hex.EncodeToString(h[:])
	r.Status = "passed_scoped"
	for _, c := range r.Checks {
		if strings.HasSuffix(c, ":failed") {
			r.Status = "failed_scoped"
		}
	}
	return r, nil
}
func reconcile(a audit, p apps, x ext) report {
	r := report{SchemaVersion: 1, Decision: "review_required", InputSHA256: map[string]string{}, Pending: []string{"Operator-reviewed R1-R9 positive/negative/configuration acceptance remains required.", "R2 native memory, CGI platform-specific applicability and vendor patch prerequisites remain unresolved.", "Real application compatibility requires explicit independent application execution, authentication and deployment provenance.", "Mentor and 31/31 v1 scope acceptance remain pending."}}
	controls := map[string][]string{}
	for _, c := range p.Checks {
		if c.Status == "passed" {
			controls[c.Area] = append(controls[c.Area], c.ID)
		}
	}
	for _, v := range a.Areas {
		z := area{ID: v.ID, Name: v.Name, Confirmed: v.Confirmed, Negative: v.Negative, Historical: v.Historical, Acceptance: "review_required", Checks: controls[v.ID]}
		if v.Confirmed == 0 {
			z.Missing = append(z.Missing, "No confirmed historical finding; determine whether a positive control is needed")
		}
		if v.Negative == 0 {
			z.Missing = append(z.Missing, "No mapped historical negative control")
		}
		if len(z.Checks) == 0 {
			z.Missing = append(z.Missing, "No mapped passing application control in this report")
		}
		if v.ID == "R2" {
			if x.R2Checks != 32 {
				z.Missing = append(z.Missing, "32 scoped R2 evidence checks not verified")
			}
			z.Missing = append(z.Missing, "Native and CGI prerequisites require independent evidence")
		}
		if v.ID == "R8" {
			z.Missing = append(z.Missing, "Authentication and POST need independent application evidence")
		}
		r.Areas = append(r.Areas, z)
	}
	return r
}
func main() {
	auditPath := flag.String("audit", "v09948-full-review.json", "historical evidence audit")
	appsPath := flag.String("apps", "v09948-app-controls.json", "application controls report")
	extPath := flag.String("extended", "v09948-extended-review.json", "R2 and runtime review")
	manifest := flag.String("app-manifest", "", "optional independent localhost application probe manifest")
	authorize := flag.Bool("authorize-app", false, "explicitly authorize configured local app requests")
	out := flag.String("output", "v09948-closure.json", "output report")
	flag.Parse()
	var a audit
	var p apps
	var x ext
	r := report{Decision: "review_required"}
	var e error
	var ha, hp, hx string
	if ha, e = load(*auditPath, &a); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	if hp, e = load(*appsPath, &p); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	if hx, e = load(*extPath, &x); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	if len(a.Areas) != 9 || len(p.Checks) == 0 || x.R2Checks != 32 {
		fmt.Fprintln(os.Stderr, "missing expected audit, application controls, or R2 scoped evidence")
		os.Exit(1)
	}
	r = reconcile(a, p, x)
	r.InputSHA256 = map[string]string{"audit": ha, "apps": hp, "extended": hx}
	if *manifest != "" {
		var s probeSpec
		var hm string
		if hm, e = load(*manifest, &s); e != nil {
			fmt.Fprintln(os.Stderr, e)
			os.Exit(1)
		}
		r.InputSHA256["app_manifest"] = hm
		var pr probeResult
		pr, e = runProbe(context.Background(), s, *authorize)
		if e != nil {
			fmt.Fprintln(os.Stderr, e)
			os.Exit(1)
		}
		r.Application = &pr
	}
	b, e := json.MarshalIndent(r, "", "  ")
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	if e = os.MkdirAll(filepath.Dir(*out), 0755); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	if e = os.WriteFile(*out, append(b, '\n'), 0600); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	fmt.Printf("v0.99.48 closure: %s (%d areas; independent application=%t); %s\n", r.Decision, len(r.Areas), r.Application != nil, *out)
}
