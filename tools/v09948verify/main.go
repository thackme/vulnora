// v09948verify extends the historical coverage audit with verified later R2 evidence
// and bounded compatibility checks on exactly the local PHP fixtures.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type area struct {
	ID               string `json:"id"`
	HistoricalStatus string `json:"historical_status"`
	Acceptance       string `json:"acceptance"`
}
type prior struct {
	SchemaVersion             int    `json:"schema_version"`
	Decision                  string `json:"decision"`
	HistoricalSourcesVerified int    `json:"historical_sources_verified"`
	Areas                     []area `json:"areas"`
}
type source struct {
	Kind     string `json:"kind"`
	Path     string `json:"path"`
	SHA256   string `json:"sha256"`
	Checks   int    `json:"passed_checks"`
	Requests int    `json:"requests"`
}
type integrated struct {
	SchemaVersion int      `json:"schema_version"`
	Requirement   string   `json:"requirement"`
	Decision      string   `json:"decision"`
	Sources       []source `json:"sources"`
}
type check struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}
type deployment struct {
	Name     string  `json:"name"`
	Runtime  string  `json:"runtime"`
	Checks   []check `json:"checks"`
	Requests int     `json:"requests"`
	Status   string  `json:"status"`
}
type coverage struct {
	ID               string `json:"id"`
	HistoricalStatus string `json:"historical_status"`
	LaterR2Evidence  string `json:"later_r2_evidence,omitempty"`
	Acceptance       string `json:"acceptance"`
}
type report struct {
	SchemaVersion int               `json:"schema_version"`
	Decision      string            `json:"decision"`
	InputSHA256   map[string]string `json:"input_sha256"`
	Areas         []coverage        `json:"areas"`
	R2Sources     int               `json:"r2_sources"`
	R2Checks      int               `json:"r2_scoped_checks"`
	Deployments   []deployment      `json:"deployments"`
	Pending       []string          `json:"pending"`
	Limitations   []string          `json:"limitations"`
}

func readJSON(path string, value any) (string, error) {
	b, e := os.ReadFile(path)
	if e != nil {
		return "", e
	}
	if len(b) > 20<<20 {
		return "", errors.New("evidence exceeds 20 MiB")
	}
	if len(bytes.TrimSpace(b)) >= 3 && bytes.Equal(b[:3], []byte{0xef, 0xbb, 0xbf}) {
		return "", errors.New("UTF-8 BOM not permitted")
	}
	if e = json.Unmarshal(b, value); e != nil {
		return "", e
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:]), nil
}
func localURL(raw string) (string, error) {
	u, e := url.Parse(raw)
	if e != nil {
		return "", e
	}
	if u.Scheme != "http" || u.Hostname() != "127.0.0.1" || u.Port() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", errors.New("only http://127.0.0.1:<port> supported")
	}
	if u.Port() != "18099" && u.Port() != "18100" && u.Port() != "18101" {
		return "", errors.New("unexpected fixture port")
	}
	return strings.TrimRight(raw, "/"), nil
}
func do(ctx context.Context, client *http.Client, method, target, ctype string, body io.Reader) (map[string]any, error) {
	req, e := http.NewRequestWithContext(ctx, method, target, body)
	if e != nil {
		return nil, e
	}
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	resp, e := client.Do(req)
	if e != nil {
		return nil, e
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	b, e := io.ReadAll(io.LimitReader(resp.Body, 4097))
	if e != nil {
		return nil, e
	}
	if len(b) > 4096 {
		return nil, errors.New("response too large")
	}
	var v map[string]any
	if e = json.Unmarshal(b, &v); e != nil {
		return nil, e
	}
	return v, nil
}
func fixtureProbe(ctx context.Context, name, raw, expectedSAPI, expectedID string, uploads bool) (deployment, error) {
	d := deployment{Name: name, Runtime: expectedSAPI, Checks: []check{}, Status: "review_required"}
	base, e := localURL(raw)
	if e != nil {
		return d, e
	}
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	add := func(id string, pass bool) {
		s := "failed"
		if pass {
			s = "passed"
		}
		d.Checks = append(d.Checks, check{ID: id, Status: s})
	}
	runtime, e := do(ctx, c, "GET", base+"/runtime.php", "", nil)
	if e != nil {
		return d, fmt.Errorf("%s runtime: %w", name, e)
	}
	d.Requests++
	add("runtime_identity", runtime["fixture_id"] == expectedID && runtime["sapi"] == expectedSAPI)
	if expectedSAPI == "fpm-fcgi" {
		add("upload_setting", runtime["file_uploads"] == uploads)
		var body bytes.Buffer
		w := multipart.NewWriter(&body)
		p, e := w.CreateFormFile("probe", "benign.txt")
		if e != nil {
			return d, e
		}
		_, _ = p.Write([]byte("VULNORA-COMPAT-BENIGN"))
		_ = w.Close()
		upload, e := do(ctx, c, "POST", base+"/multipart.php", w.FormDataContentType(), &body)
		if e != nil {
			return d, fmt.Errorf("%s multipart: %w", name, e)
		}
		d.Requests++
		add("multipart_control", upload["fixture_id"] == expectedID && upload["received"] == uploads)
	} else {
		response, e := do(ctx, c, "GET", base+"/query.php?token=COMPAT48", "", nil)
		if e != nil {
			return d, fmt.Errorf("%s CGI query: %w", name, e)
		}
		d.Requests++
		add("query_parameter", response["fixture_id"] == expectedID && response["token_accepted"] == true && response["token"] == "COMPAT48")
	}
	for _, v := range d.Checks {
		if v.Status != "passed" {
			return d, fmt.Errorf("%s: check %s failed", name, v.ID)
		}
	}
	d.Status = "passed_scoped"
	return d, nil
}
func run(ctx context.Context, auditPath, r2Path, root string, live bool) (report, error) {
	r := report{SchemaVersion: 1, Decision: "review_required", InputSHA256: map[string]string{}, Limitations: []string{"This validates only named localhost fixture configurations, not arbitrary real-world PHP applications.", "FPM/CGI controls do not establish R2 native memory safety or CGI argument-injection exploitability.", "No authenticated application flow is tested; external deployment attestations and independent acceptance are still required."}}
	var a prior
	h, e := readJSON(auditPath, &a)
	if e != nil {
		return r, e
	}
	r.InputSHA256["historical_audit"] = h
	if a.SchemaVersion != 1 || a.Decision != "review_required" || a.HistoricalSourcesVerified != 42 || len(a.Areas) != 9 {
		return r, errors.New("historical audit identity or completeness mismatch")
	}
	var i integrated
	h, e = readJSON(r2Path, &i)
	if e != nil {
		return r, e
	}
	r.InputSHA256["integrated_r2"] = h
	if i.SchemaVersion != 1 || i.Requirement != "R2" || i.Decision != "review_required" || len(i.Sources) != 3 {
		return r, errors.New("R2 report identity/structure mismatch")
	}
	kinds := map[string]int{}
	for _, s := range i.Sources {
		if s.Kind != "cli" && s.Kind != "fpm" && s.Kind != "cgi" {
			return r, errors.New("unexpected R2 source")
		}
		if kinds[s.Kind] != 0 || s.Checks <= 0 || s.Requests <= 0 || len(s.SHA256) != 64 {
			return r, errors.New("invalid R2 source")
		}
		if s.Path == "" || filepath.Base(s.Path) != s.Path || s.Path == "." || s.Path == ".." || strings.ContainsAny(s.Path, `/\`) {
			return r, errors.New("unsafe R2 evidence path")
		}
		sourceBytes, readErr := os.ReadFile(filepath.Join(root, s.Path))
		if readErr != nil {
			return r, readErr
		}
		sourceHash := sha256.Sum256(sourceBytes)
		if !strings.EqualFold(hex.EncodeToString(sourceHash[:]), s.SHA256) {
			return r, fmt.Errorf("R2 source hash mismatch: %s", s.Path)
		}
		kinds[s.Kind] = s.Checks
		r.R2Checks += s.Checks
		r.R2Sources++
	}
	if kinds["cli"] != 10 || kinds["fpm"] != 12 || kinds["cgi"] != 10 || r.R2Checks != 32 {
		return r, errors.New("R2 check totals mismatch")
	}
	ids := map[string]bool{}
	for _, a := range a.Areas {
		if ids[a.ID] || a.Acceptance != "review_required" {
			return r, errors.New("duplicate area or unexpected acceptance")
		}
		ids[a.ID] = true
		item := coverage{ID: a.ID, HistoricalStatus: a.HistoricalStatus, Acceptance: "review_required"}
		if a.ID == "R2" {
			item.LaterR2Evidence = "32_scoped_checks_verified_in_integrated_report"
		}
		r.Areas = append(r.Areas, item)
	}
	for n := 1; n <= 9; n++ {
		if !ids[fmt.Sprintf("R%d", n)] {
			return r, errors.New("missing R area")
		}
	}
	if live {
		for _, cfg := range []struct {
			name, url, sapi, id string
			uploads             bool
		}{{"fpm_restricted", "http://127.0.0.1:18099", "fpm-fcgi", "vulnora-r2-fpm-v09941", false}, {"fpm_observable", "http://127.0.0.1:18100", "fpm-fcgi", "vulnora-r2-fpm-v09941", true}, {"cgi", "http://127.0.0.1:18101", "cgi-fcgi", "vulnora-r2-cgi-v09942", false}} {
			d, e := fixtureProbe(ctx, cfg.name, cfg.url, cfg.sapi, cfg.id, cfg.uploads)
			if e != nil {
				return r, e
			}
			r.Deployments = append(r.Deployments, d)
		}
	}
	r.Pending = []string{"Validate all R1-R9 area-specific positive/negative controls and independently approve coverage", "Provide distinct authorized application deployment attestations, including authentication and POST behavior", "Resolve native R2 memory/CGI applicability and remaining severity reviews", "Complete mentor and v1scope acceptance"}
	return r, nil
}
func main() {
	audit := flag.String("audit", "v09948-full-review.json", "historical audited report")
	r2 := flag.String("r2", "r2-integrated-v09943.json", "integrated R2 report")
	root := flag.String("root", ".", "directory containing R2 evidence source reports")
	live := flag.Bool("live-local", false, "run bounded localhost compatibility probes on three existing Docker fixtures")
	out := flag.String("output", "v09948-extended-review.json", "output report")
	flag.Parse()
	r, e := run(context.Background(), *audit, *r2, *root, *live)
	if e != nil {
		fmt.Fprintln(os.Stderr, "v0.99.48 extended verification rejected:", e)
		os.Exit(1)
	}
	b, _ := json.MarshalIndent(r, "", "  ")
	if e = os.WriteFile(*out, append(b, '\n'), 0600); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	fmt.Printf("v0.99.48 extended review: %s (%d/9 areas; %d R2 checks; %d scoped deployments); %s\n", r.Decision, len(r.Areas), r.R2Checks, len(r.Deployments), *out)
}
