// r2cgi performs harmless, bounded observations on an exact localhost PHP-CGI fixture.
// It never sends interpreter options, arbitrary payloads, or remote traffic.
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
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const fixtureID = "vulnora-r2-cgi-v09942"

type Check struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}
type Report struct {
	SchemaVersion int               `json:"schema_version"`
	Requirement   string            `json:"requirement"`
	Decision      string            `json:"decision"`
	Runtime       string            `json:"runtime"`
	FixtureSHA256 map[string]string `json:"fixture_sha256"`
	Requests      int               `json:"requests"`
	Checks        []Check           `json:"checks"`
	Limitations   []string          `json:"limitations"`
}
type runtimeResponse struct {
	FixtureID     string `json:"fixture_id"`
	SAPI          string `json:"sapi"`
	PHPVersion    string `json:"php_version"`
	ForceRedirect string `json:"cgi_force_redirect"`
	FixPathInfo   string `json:"cgi_fix_pathinfo"`
}
type queryResponse struct {
	FixtureID string  `json:"fixture_id"`
	SAPI      string  `json:"sapi"`
	Accepted  bool    `json:"token_accepted"`
	Token     *string `json:"token"`
}
type stateResponse struct {
	FixtureID string `json:"fixture_id"`
	SAPI      string `json:"sapi"`
	First     int    `json:"request_local_first"`
	Second    int    `json:"request_local_second"`
}
type sessionResponse struct {
	FixtureID string `json:"fixture_id"`
	SAPI      string `json:"sapi"`
	Count     int    `json:"session_count"`
}

func localBase(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	if u.Scheme != "http" || u.Hostname() != "127.0.0.1" || u.Port() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", errors.New("only literal http://127.0.0.1:<port> is allowed")
	}
	if _, err = net.LookupPort("tcp", u.Port()); err != nil {
		return "", err
	}
	return strings.TrimSuffix(u.String(), "/"), nil
}
func newClient(withCookies bool) (*http.Client, error) {
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if withCookies {
		jar, e := cookiejar.New(nil)
		if e != nil {
			return nil, e
		}
		c.Jar = jar
	}
	return c, nil
}
func get(ctx context.Context, c *http.Client, endpoint string, target any) error {
	req, e := http.NewRequestWithContext(ctx, "GET", endpoint, nil)
	if e != nil {
		return e
	}
	res, e := c.Do(req)
	if e != nil {
		return e
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return fmt.Errorf("HTTP %d", res.StatusCode)
	}
	b, e := io.ReadAll(io.LimitReader(res.Body, 4097))
	if e != nil {
		return e
	}
	if len(b) > 4096 {
		return errors.New("response over limit")
	}
	d := json.NewDecoder(strings.NewReader(string(b)))
	d.DisallowUnknownFields()
	if e = d.Decode(target); e != nil {
		return e
	}
	return nil
}
func hashes(root string) (map[string]string, error) {
	names := []string{"compose.yaml", "Dockerfile", "lighttpd.conf", "app/runtime.php", "app/query.php", "app/state.php", "app/session.php"}
	out := map[string]string{}
	for _, name := range names {
		b, e := os.ReadFile(filepath.Join(root, filepath.FromSlash(name)))
		if e != nil {
			return nil, e
		}
		h := sha256.Sum256(b)
		out[name] = hex.EncodeToString(h[:])
	}
	return out, nil
}
func assess(ctx context.Context, base string, hashes map[string]string) (Report, error) {
	r := Report{SchemaVersion: 1, Requirement: "R2", Decision: "review_required", Runtime: "isolated lighttpd mod_cgi invoking php-cgi (Docker)", FixtureSHA256: hashes, Checks: []Check{}, Limitations: []string{
		"This fixture uses CGI, not PHP-FPM; it verifies only named harmless requests and runtime identification.",
		"Normal query parsing is not a security test for CGI interpreter argument injection; no interpreter option payloads are sent.",
		"Per-request PHP static variable reset and application session isolation are not proof of native worker-state isolation or memory safety.",
		"No memory-corruption, php2shell, arbitrary CGI argument exploitation, or advisory applicability is established.",
		"The fixture uses Debian's available php-cgi package; record actual PHP version before mapping any advisory.",
		"R2 and overall v1.0.0 remain review_required pending independent advisory and worker/memory evidence.",
	}}
	add := func(id string, valid bool, detail string) {
		status := "failed"
		if valid {
			status = "passed"
		}
		r.Checks = append(r.Checks, Check{id, status, detail})
	}
	checkID := func(id, sapi string) error {
		if id != fixtureID {
			return fmt.Errorf("%s fixture identity mismatch", sapi)
		}
		if sapi != "cgi-fcgi" {
			return fmt.Errorf("expected cgi-fcgi SAPI, got %q", sapi)
		}
		return nil
	}
	c, _ := newClient(false)
	var rt runtimeResponse
	r.Requests++
	if e := get(ctx, c, base+"/runtime.php", &rt); e != nil {
		return r, e
	}
	if e := checkID(rt.FixtureID, rt.SAPI); e != nil {
		return r, e
	}
	add("cgi_sapi", true, "Actual CGI SAPI cgi-fcgi observed; php version="+rt.PHPVersion)
	add("cgi_settings_reported", rt.ForceRedirect != "" && rt.FixPathInfo != "", "CGI configuration values observed; not an argument-injection mitigation proof")
	for _, token := range []string{"VULNORA42A", "VULNORA42B"} {
		var q queryResponse
		r.Requests++
		if e := get(ctx, c, base+"/query.php?token="+token, &q); e != nil {
			return r, e
		}
		if e := checkID(q.FixtureID, q.SAPI); e != nil {
			return r, e
		}
		add("query_"+strings.ToLower(token), q.Accepted && q.Token != nil && *q.Token == token, "Harmless GET parameter round trip; no CGI options sent")
	}
	for i := 0; i < 2; i++ {
		var s stateResponse
		r.Requests++
		if e := get(ctx, c, base+"/state.php", &s); e != nil {
			return r, e
		}
		if e := checkID(s.FixtureID, s.SAPI); e != nil {
			return r, e
		}
		add(fmt.Sprintf("request_local_reset_%d", i+1), s.First == 1 && s.Second == 2, "PHP userland static counter resets per request; does not assess stale native memory")
	}
	a, _ := newClient(true)
	b, _ := newClient(true)
	for _, step := range []struct {
		client   *http.Client
		expected int
		label    string
	}{{a, 1, "session_a_first"}, {a, 2, "session_a_repeat"}, {b, 1, "session_b_first"}, {a, 3, "session_a_after_b"}} {
		var s sessionResponse
		r.Requests++
		if e := get(ctx, step.client, base+"/session.php", &s); e != nil {
			return r, e
		}
		if e := checkID(s.FixtureID, s.SAPI); e != nil {
			return r, e
		}
		add(step.label, s.Count == step.expected, "Cookie-scoped PHP session counter; intentional persistence versus independent client")
	}
	ok := true
	for _, c := range r.Checks {
		if c.Status != "passed" {
			ok = false
			break
		}
	}
	if ok {
		r.Decision = "passed_scoped"
	} else {
		r.Decision = "failed_scoped"
	}
	return r, nil
}
func run(ctx context.Context, fixture, base, output string) error {
	u, e := localBase(base)
	if e != nil {
		return e
	}
	h, e := hashes(fixture)
	if e != nil {
		return e
	}
	r, e := assess(ctx, u, h)
	if e != nil {
		return fmt.Errorf("CGI fixture failed: %w", e)
	}
	b, e := json.MarshalIndent(r, "", "  ")
	if e != nil {
		return e
	}
	if e = os.WriteFile(output, append(b, '\n'), 0600); e != nil {
		return e
	}
	passed := 0
	for _, c := range r.Checks {
		if c.Status == "passed" {
			passed++
		}
	}
	fmt.Printf("R2 CGI fixture: %s (%d/%d checks; %d requests). R2 release review still required.\n", r.Decision, passed, len(r.Checks), r.Requests)
	if r.Decision != "passed_scoped" {
		return errors.New("scoped CGI validation failed")
	}
	return nil
}
func main() {
	fixture := flag.String("fixture", "lab/r2cgi", "fixture source directory")
	base := flag.String("base", "http://127.0.0.1:18101", "local CGI fixture base URL")
	output := flag.String("output", "r2-cgi-v09942.json", "output report")
	flag.Parse()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	if e := run(ctx, *fixture, *base, *output); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
