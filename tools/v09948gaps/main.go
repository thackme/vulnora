// v09948gaps reconciles prior real-operator evidence with read-only Mutillidae
// route observations. It never confirms vulnerabilities from route availability.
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
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

type Prior struct {
	Security string `json:"security"`
	Checks   []struct {
		Area   string `json:"area"`
		Name   string `json:"name"`
		Status string `json:"status"`
		Detail string `json:"detail"`
	} `json:"checks"`
}
type Check struct {
	Area       string `json:"area"`
	Name       string `json:"name"`
	Status     string `json:"status"`
	HTTPStatus int    `json:"http_status,omitempty"`
	DurationMS int64  `json:"duration_ms,omitempty"`
	SHA256     string `json:"body_sha256,omitempty"`
	Detail     string `json:"detail"`
}
type Report struct {
	Version           string   `json:"version"`
	Decision          string   `json:"decision"`
	Target            string   `json:"target"`
	PriorReportSHA256 string   `json:"prior_report_sha256"`
	Checks            []Check  `json:"checks"`
	Requests          int      `json:"requests"`
	Pending           []string `json:"pending"`
}
type route struct{ area, name, path string }

var routes = []route{
	{"R1", "mutillidae_inclusion_route", "/mutillidae/index.php?page=arbitrary-file-inclusion.php"},
	{"R3", "mutillidae_upload_form", "/mutillidae/index.php?page=upload-file.php"},
	{"R7", "mutillidae_document_baseline", "/mutillidae/index.php?page=document-viewer.php&PathToDocument=robots.txt"},
	{"R9", "mutillidae_phpinfo_route", "/mutillidae/index.php?page=phpinfo.php"},
}

func validateOrigin(raw, allow string) (string, error) {
	u, e := url.Parse(raw)
	if e != nil || u == nil || u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", errors.New("plain HTTP origin required")
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil || ip.To4() == nil || !(ip.IsPrivate() || ip.IsLoopback()) || u.Hostname() != allow {
		return "", errors.New("explicit exact private IPv4 allow-host required")
	}
	if u.Port() != "" && u.Port() != "80" && u.Port() != "8080" && !ip.IsLoopback() {
		return "", errors.New("private lab port must be 80 or 8080")
	}
	return "http://" + u.Host, nil
}
func observe(ctx context.Context, c *http.Client, base string, q route) Check {
	ch := Check{Area: q.area, Name: q.name, Status: "review_required", Detail: "no vulnerability claim: route availability only"}
	start := time.Now()
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, base+q.path, nil)
	if e != nil {
		ch.Detail = "request construction failed"
		return ch
	}
	resp, e := c.Do(req)
	ch.DurationMS = time.Since(start).Milliseconds()
	if e != nil {
		ch.Detail = "request failed or timed out; no response evidence"
		return ch
	}
	defer resp.Body.Close()
	ch.HTTPStatus = resp.StatusCode
	b, e := io.ReadAll(io.LimitReader(resp.Body, 256*1024+1))
	ch.DurationMS = time.Since(start).Milliseconds()
	if e != nil || len(b) > 256*1024 {
		ch.Detail = "response unavailable or exceeded bounded capture"
		return ch
	}
	h := sha256.Sum256(b)
	ch.SHA256 = hex.EncodeToString(h[:])
	if resp.StatusCode != 200 {
		ch.Detail = fmt.Sprintf("HTTP %d; application route not validated", resp.StatusCode)
		return ch
	}
	lower := strings.ToLower(string(b))
	if !strings.Contains(lower, "mutillidae") {
		ch.Detail = "HTTP 200 but Mutillidae identity not established"
		return ch
	}
	ch.Status = "observed"
	ch.Detail = "HTTP 200 and Mutillidae identity observed; no injection, upload, disclosure or traversal confirmed"
	return ch
}
func reconcile(base string, prior []byte, p Prior, checks []Check) Report {
	h := sha256.Sum256(prior)
	r := Report{Version: "v0.99.48", Decision: "review_required", Target: base, PriorReportSHA256: hex.EncodeToString(h[:]), Checks: checks, Requests: len(checks), Pending: []string{
		"R1 file inclusion: route presence is not a controlled read/negative comparison.",
		"R3 upload: form availability is not file-type acceptance or safe rejection evidence; no file submitted.",
		"R4 deserialization: no approved real-application endpoint identified; not assessed.",
		"R7 traversal: document baseline is not a traversal positive/negative control.",
		"R9 PHP configuration: exposed route must be manually reviewed; no exposure finding automatically asserted.",
		"R2 native/CGI evidence and all R1-R9 independent acceptance remain open.",
	}}
	if p.Security != "low" {
		r.Checks = append(r.Checks, Check{Area: "R8", Name: "prior_security_low", Status: "review_required", Detail: "prior report did not attest low security"})
	}
	for _, it := range p.Checks {
		if it.Area == "R5" || it.Area == "R6" {
			r.Checks = append(r.Checks, Check{Area: it.Area, Name: "prior_" + it.Name, Status: it.Status, Detail: it.Detail})
		}
	}
	r.Checks = append(r.Checks, Check{Area: "R4", Name: "deserialization_app_endpoint", Status: "not_assessed", Detail: "no approved endpoint supplied; existing lab controls remain separate"})
	return r
}
func main() {
	baseF := flag.String("base", "http://192.168.28.130", "exact XAMPP origin")
	allow := flag.String("allow-host", "", "exact authorized private IPv4 host")
	authorize := flag.Bool("authorize-lab", false, "confirm authorization")
	priorF := flag.String("prior", "v09948-real-assessment.json", "previous operator result")
	timeout := flag.Duration("timeout", 45*time.Second, "per-request timeout, 1s..60s")
	output := flag.String("output", "v09948-gaps-review.json", "private output report")
	flag.Parse()
	if !*authorize || *timeout < time.Second || *timeout > 60*time.Second {
		fmt.Fprintln(os.Stderr, "authorization required; timeout 1s..60s")
		os.Exit(2)
	}
	base, e := validateOrigin(*baseF, *allow)
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(2)
	}
	prior, e := os.ReadFile(*priorF)
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	var p Prior
	if e = json.Unmarshal(prior, &p); e != nil || len(p.Checks) == 0 {
		fmt.Fprintln(os.Stderr, "invalid or empty previous operator report")
		os.Exit(1)
	}
	client := &http.Client{Timeout: *timeout, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	checks := make([]Check, 0, len(routes))
	for _, q := range routes {
		checks = append(checks, observe(context.Background(), client, base, q))
	}
	r := reconcile(base, prior, p, checks)
	b, _ := json.MarshalIndent(r, "", "  ")
	if e = os.WriteFile(*output, append(b, '\n'), 0600); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	for _, c := range r.Checks {
		fmt.Printf("%s %s: %s (%dms)\n", c.Area, c.Name, c.Status, c.DurationMS)
	}
	fmt.Printf("v0.99.48 gap review: %s (%d read-only requests); %s\n", r.Decision, r.Requests, *output)
	for _, c := range checks {
		if c.Status != "observed" {
			os.Exit(1)
		}
	}
}
