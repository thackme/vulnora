// v09948controls performs tightly bounded, read-only comparisons on an authorized
// Mutillidae training deployment. Observations are not vulnerability confirmations.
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

const maxBody = 512 * 1024

type Observation struct {
	Area       string `json:"area"`
	Name       string `json:"name"`
	Status     string `json:"status"`
	HTTPStatus int    `json:"http_status,omitempty"`
	DurationMS int64  `json:"duration_ms"`
	BodySHA256 string `json:"body_sha256,omitempty"`
	Detail     string `json:"detail"`
}
type Report struct {
	Version      string        `json:"version"`
	Decision     string        `json:"decision"`
	Target       string        `json:"target"`
	PriorSHA256  string        `json:"prior_sha256"`
	Requests     int           `json:"requests"`
	Observations []Observation `json:"observations"`
	Pending      []string      `json:"pending"`
}
type priorReport struct {
	Checks []struct{ Area, Name, Status, Detail string } `json:"checks"`
}

func origin(raw, allow string) (string, error) {
	u, e := url.Parse(raw)
	if e != nil || u == nil || u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", errors.New("plain HTTP origin required")
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil || ip.To4() == nil || (!ip.IsPrivate() && !ip.IsLoopback()) || u.Hostname() != allow {
		return "", errors.New("exact explicitly allowed private IPv4 required")
	}
	if u.Port() != "" && u.Port() != "80" && u.Port() != "8080" && !ip.IsLoopback() {
		return "", errors.New("unsupported lab port")
	}
	return "http://" + u.Host, nil
}
func safePath(p string) bool {
	return strings.HasPrefix(p, "/mutillidae/") && !strings.Contains(p, "\\") && !strings.Contains(p, "..") && !strings.Contains(strings.ToLower(p), "%2f") && !strings.Contains(p, "//")
}
func client(t time.Duration) *http.Client {
	return &http.Client{Timeout: t, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

type response struct {
	code     int
	body     []byte
	hash     string
	ms       int64
	location string
}

func fetch(ctx context.Context, c *http.Client, base, path string) (response, error) {
	if !safePath(path) {
		return response{}, errors.New("out-of-scope path")
	}
	start := time.Now()
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
	if e != nil {
		return response{}, e
	}
	res, e := c.Do(req)
	if e != nil {
		return response{ms: time.Since(start).Milliseconds()}, e
	}
	defer res.Body.Close()
	b, e := io.ReadAll(io.LimitReader(res.Body, maxBody+1))
	r := response{code: res.StatusCode, ms: time.Since(start).Milliseconds(), location: res.Header.Get("Location")}
	if e != nil {
		return r, e
	}
	if len(b) > maxBody {
		return r, errors.New("bounded response size exceeded")
	}
	h := sha256.Sum256(b)
	r.body = b
	r.hash = hex.EncodeToString(h[:])
	return r, nil
}
func observe(ctx context.Context, c *http.Client, base, area, name, path string) (Observation, response) {
	r, e := fetch(ctx, c, base, path)
	o := Observation{Area: area, Name: name, Status: "review_required", HTTPStatus: r.code, DurationMS: r.ms, BodySHA256: r.hash}
	if e != nil {
		o.Detail = "request failed or timed out: " + e.Error()
		return o, r
	}
	if r.code != 200 {
		o.Detail = fmt.Sprintf("HTTP %d; route not validated", r.code)
		return o, r
	}
	if !strings.Contains(strings.ToLower(string(r.body)), "mutillidae") {
		o.Detail = "HTTP 200 but expected application identity missing"
		return o, r
	}
	o.Status = "observed"
	o.Detail = "application route responded; vulnerability not established"
	return o, r
}
func redirectPath(raw, base string) (string, error) {
	if raw == "" {
		return "", errors.New("no Location header")
	}
	u, e := url.Parse(raw)
	if e != nil {
		return "", e
	}
	b, _ := url.Parse(base)
	v := b.ResolveReference(u)
	if v.Scheme != b.Scheme || v.Host != b.Host || v.User != nil || v.Fragment != "" || !safePath(v.EscapedPath()) {
		return "", errors.New("redirect outside approved application or origin")
	}
	if v.RawQuery != "" { // only permit known page navigation; no ambiguous encoded params
		q, e := url.ParseQuery(v.RawQuery)
		if e != nil || len(q) != 1 || len(q["page"]) != 1 || strings.ContainsAny(q.Get("page"), "/\\%") {
			return "", errors.New("redirect query not approved")
		}
	}
	return v.RequestURI(), nil
}
func run(ctx context.Context, base string, timeout time.Duration, prior []byte) Report {
	h := sha256.Sum256(prior)
	report := Report{Version: "v0.99.48", Decision: "review_required", Target: base, PriorSHA256: hex.EncodeToString(h[:]), Observations: []Observation{}, Pending: []string{
		"R1: benign response difference is not controlled file-read proof; positive and negative findings require independent review.",
		"R3: upload route/redirect inspection does not validate upload acceptance or rejection; no file submitted.",
		"R4: no approved deserialization endpoint; not assessed.",
		"R5: retain prior not_demonstrated unless separately corroborated; no new command payloads.",
		"R7: public document comparison is not proof of sensitive traversal.",
		"R9: PHP configuration markers indicate exposure candidates, not independently accepted risk.",
		"R2 prerequisites and mentor/v1scope signoff remain open.",
	}}
	c := client(timeout)
	add := func(o Observation) { report.Observations = append(report.Observations, o) }
	o1, r1 := observe(ctx, c, base, "R1", "inclusion_baseline", "/mutillidae/index.php?page=arbitrary-file-inclusion.php")
	report.Requests++
	add(o1)
	o2, r2 := observe(ctx, c, base, "R1", "inclusion_benign_unknown_page", "/mutillidae/index.php?page=arbitrary-file-inclusion.php&vulnora_probe=nonexistent-v09948")
	report.Requests++
	if o2.Status == "observed" && o1.Status == "observed" {
		o2.Detail = fmt.Sprintf("benign query comparison: response_hash_equal=%t; no file contents requested", r1.hash == r2.hash)
	}
	add(o2)
	o3, r3 := observe(ctx, c, base, "R7", "document_public_baseline", "/mutillidae/index.php?page=document-viewer.php&PathToDocument=robots.txt")
	report.Requests++
	add(o3)
	o4, r4 := observe(ctx, c, base, "R7", "document_nonexistent_control", "/mutillidae/index.php?page=document-viewer.php&PathToDocument=vulnora-nonexistent-v09948.txt")
	report.Requests++
	if o3.Status == "observed" && o4.Status == "observed" {
		o4.Detail = fmt.Sprintf("public vs nonexistent document: response_hash_equal=%t; no parent-path or sensitive-file access", r3.hash == r4.hash)
	}
	add(o4)
	o5, r5 := observe(ctx, c, base, "R3", "upload_route", "/mutillidae/index.php?page=upload-file.php")
	report.Requests++
	if r5.code >= 300 && r5.code < 400 {
		if p, e := redirectPath(r5.location, base); e != nil {
			o5.Detail = "HTTP redirect target rejected or unavailable: " + e.Error()
		} else {
			o5.Status = "observed"
			o5.Detail = "HTTP redirect remains in approved app; destination assessed separately"
			o6, _ := observe(ctx, c, base, "R3", "upload_redirect_destination", p)
			report.Requests++
			add(o5)
			add(o6)
			goto config
		}
	}
	add(o5)
config:
	o7, r7 := observe(ctx, c, base, "R9", "phpinfo_configuration_route", "/mutillidae/index.php?page=phpinfo.php")
	report.Requests++
	if o7.Status == "observed" {
		s := strings.ToLower(string(r7.body))
		markers := 0
		for _, v := range []string{"php version", "phpinfo()", "configuration file (php.ini) path", "loaded configuration file", "php credits"} {
			if strings.Contains(s, v) {
				markers++
			}
		}
		if markers >= 2 {
			o7.Detail = fmt.Sprintf("PHP configuration markers observed (%d of 5); exposure candidate, manual verification required", markers)
		} else {
			o7.Status = "review_required"
			o7.Detail = "generic Mutillidae HTML observed without enough PHP configuration markers"
		}
	}
	add(o7)
	var p priorReport
	if json.Unmarshal(prior, &p) == nil {
		for _, item := range p.Checks {
			if item.Area == "R5" || item.Area == "R6" {
				add(Observation{Area: item.Area, Name: "prior_" + item.Name, Status: item.Status, Detail: item.Detail})
			}
		}
	}
	add(Observation{Area: "R4", Name: "deserialization_live", Status: "not_assessed", Detail: "no approved route and no request sent"})
	return report
}
func main() {
	baseF := flag.String("base", "http://192.168.28.130", "exact XAMPP origin")
	allow := flag.String("allow-host", "", "exact allowed private IPv4")
	auth := flag.Bool("authorize-lab", false, "confirm authorization")
	priorF := flag.String("prior", "v09948-real-assessment.json", "prior assessment report")
	timeout := flag.Duration("timeout", 45*time.Second, "per request 1-60s")
	out := flag.String("output", "v09948-controls-review.json", "output JSON")
	flag.Parse()
	if !*auth || *timeout < time.Second || *timeout > 60*time.Second {
		fmt.Fprintln(os.Stderr, "authorization required; timeout must be 1s..60s")
		os.Exit(2)
	}
	base, e := origin(*baseF, *allow)
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(2)
	}
	prior, e := os.ReadFile(*priorF)
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	var p priorReport
	if e = json.Unmarshal(prior, &p); e != nil || len(p.Checks) == 0 {
		fmt.Fprintln(os.Stderr, "prior report missing checks")
		os.Exit(1)
	}
	r := run(context.Background(), base, *timeout, prior)
	b, _ := json.MarshalIndent(r, "", "  ")
	if e = os.WriteFile(*out, append(b, '\n'), 0600); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	for _, x := range r.Observations {
		fmt.Printf("%s %s: %s (HTTP %d; %dms)\n", x.Area, x.Name, x.Status, x.HTTPStatus, x.DurationMS)
	}
	fmt.Printf("v0.99.48 controlled review: %s (%d live read-only requests); %s\n", r.Decision, r.Requests, *out)
}
