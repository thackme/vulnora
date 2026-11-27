// r2dual tests two bounded R2 laboratory observations, not native corruption or CGI injection.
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

type check struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}
type report struct {
	SchemaVersion int               `json:"schema_version"`
	Requirement   string            `json:"requirement"`
	Decision      string            `json:"decision"`
	TrackA        []check           `json:"track_a_native_state_proxy"`
	TrackB        []check           `json:"track_b_cgi_argument_context"`
	TrackC        []check           `json:"track_c_fpm_multipart"`
	Requests      int               `json:"requests"`
	WorkerPIDs    []int             `json:"fpm_worker_pids"`
	FixtureSHA256 map[string]string `json:"fixture_sha256"`
	Pending       []string          `json:"pending"`
	Limitations   []string          `json:"limitations"`
}
type fpmResp struct {
	Fixture string `json:"fixture_id"`
	SAPI    string `json:"sapi"`
	PID     int    `json:"worker_pid"`
	First   int    `json:"request_local_first"`
	Second  int    `json:"request_local_second"`
	Memory  int64  `json:"memory_usage_bytes"`
	Peak    int64  `json:"memory_peak_bytes"`
}
type multipartResp struct {
	Fixture  string `json:"fixture_id"`
	SAPI     string `json:"sapi"`
	Received bool   `json:"received"`
}
type cgiResp struct {
	Fixture  string  `json:"fixture_id"`
	SAPI     string  `json:"sapi"`
	Accepted bool    `json:"label_accepted"`
	Label    *string `json:"label"`
	Count    int     `json:"query_parameter_count"`
}

func baseURL(raw string, port string) (string, error) {
	u, e := url.Parse(raw)
	if e != nil {
		return "", e
	}
	if u.Scheme != "http" || u.Host != "127.0.0.1:"+port || u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.Fragment != "" || u.User != nil || u.Opaque != "" {
		return "", errors.New("only expected localhost fixture URL accepted")
	}
	return "http://127.0.0.1:" + port, nil
}
func client() *http.Client {
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
func fetch(ctx context.Context, c *http.Client, endpoint string, out any) error {
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if e != nil {
		return e
	}
	res, e := c.Do(req)
	if e != nil {
		return e
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", res.StatusCode)
	}
	data, e := io.ReadAll(io.LimitReader(res.Body, 4097))
	if e != nil {
		return e
	}
	if len(data) > 4096 {
		return errors.New("response exceeds limit")
	}
	d := json.NewDecoder(strings.NewReader(string(data)))
	d.DisallowUnknownFields()
	if e = d.Decode(out); e != nil {
		return e
	}
	var trailing any
	if e = d.Decode(&trailing); !errors.Is(e, io.EOF) {
		return errors.New("trailing response data")
	}
	return nil
}
func hashFixtures(root string) (map[string]string, error) {
	files := []string{"lab/r2fpm/app/state_probe.php", "lab/r2cgi/app/argument_probe.php", "lab/r2cgi/lighttpd.conf", "lab/r2cgi/Dockerfile", "lab/r2fpm/compose.yaml", "lab/r2cgi/compose.yaml", "lab/r2fpm/app/multipart.php"}
	hashes := map[string]string{}
	for _, f := range files {
		b, e := os.ReadFile(filepath.Join(root, filepath.FromSlash(f)))
		if e != nil {
			return nil, e
		}
		s := sha256.Sum256(b)
		hashes[f] = hex.EncodeToString(s[:])
	}
	return hashes, nil
}
func evaluate(ctx context.Context, c *http.Client, fpm, fpmObservable, cgi string, h map[string]string) (report, error) {
	r := report{SchemaVersion: 1, Requirement: "R2", Decision: "review_required", FixtureSHA256: h, TrackA: []check{}, TrackB: []check{}, TrackC: []check{}, WorkerPIDs: []int{}, Pending: []string{
		"Native out-of-memory, stale-global and use-after-free prerequisites require separate authorized native instrumentation and vendor-validated controls",
		"CGI argument injection requires platform/advisory-specific review; named query parameters do not exercise interpreter option parsing",
		"Review vendor and distribution patch status and independent R2 acceptance before updating v1scope",
	}, Limitations: []string{
		"Bounded PHP userland memory observations and static variable resets do not prove native memory safety or absence of stale native globals.",
		"This does not allocate excessive memory, trigger OOM, inspect native process memory or execute exploits.",
		"Named query parameter parsing does not validate PHP-CGI command-line option handling or Windows codepage vulnerabilities.",
		"A passing scoped probe is supporting fixture evidence only; R2 and v1.0.0 remain review_required.",
	}}
	add := func(track *[]check, id string, ok bool, detail string) {
		status := "failed"
		if ok {
			status = "passed"
		}
		*track = append(*track, check{id, status, detail})
	}
	seen := map[int]bool{}
	for i := 0; i < 8; i++ {
		var p fpmResp
		r.Requests++
		if e := fetch(ctx, c, fpm+"/state_probe.php", &p); e != nil {
			return r, fmt.Errorf("FPM request %d: %w", i+1, e)
		}
		if p.Fixture != "vulnora-r2-fpm-v09946" || p.SAPI != "fpm-fcgi" || p.PID <= 0 {
			return r, errors.New("FPM fixture/SAPI/worker mismatch")
		}
		if !seen[p.PID] {
			r.WorkerPIDs = append(r.WorkerPIDs, p.PID)
			seen[p.PID] = true
		}
		add(&r.TrackA, fmt.Sprintf("fpm_request_%02d", i+1), p.First == 1 && p.Second == 2 && p.Memory > 0 && p.Peak >= p.Memory && p.Peak <= 64*1024*1024, "Request-local counter and bounded PHP-reported memory observation; not native-state isolation evidence")
	}
	for i, label := range []string{"ALPHA46", "-ALPHA46"} {
		var q cgiResp
		r.Requests++
		e := fetch(ctx, c, cgi+"/argument_probe.php?label="+url.QueryEscape(label), &q)
		if e != nil {
			return r, fmt.Errorf("CGI request %d: %w", i+1, e)
		}
		if q.Fixture != "vulnora-r2-cgi-v09946" || q.SAPI != "cgi-fcgi" {
			return r, errors.New("CGI fixture/SAPI mismatch")
		}
		add(&r.TrackB, fmt.Sprintf("cgi_named_value_%02d", i+1), q.Accepted && q.Label != nil && *q.Label == label && q.Count == 1, "Harmless value inside named parameter; no raw CGI interpreter arguments transmitted")
	}
	// Real PHP-FPM multipart parsing: a fixed inert marker and a missing-file negative control.
	// No submitted PHP, executable content, files stored, or external target paths.
	for _, withFile := range []bool{true, false} {
		var payload bytes.Buffer
		writer := multipart.NewWriter(&payload)
		if withFile {
			part, err := writer.CreateFormFile("probe", "marker.txt")
			if err != nil {
				return r, err
			}
			if _, err = part.Write([]byte("VULNORA_R2_MULTIPART_MARKER")); err != nil {
				return r, err
			}
		}
		if err := writer.Close(); err != nil {
			return r, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, fpmObservable+"/multipart.php", &payload)
		if err != nil {
			return r, err
		}
		req.Header.Set("Content-Type", writer.FormDataContentType())
		r.Requests++
		resp, err := c.Do(req)
		if err != nil {
			return r, fmt.Errorf("FPM multipart request: %w", err)
		}
		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 4097))
		resp.Body.Close()
		if readErr != nil || len(raw) > 4096 {
			return r, errors.New("FPM multipart oversized or unreadable")
		}
		var m multipartResp
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&m); err != nil {
			return r, fmt.Errorf("FPM multipart invalid response: %w", err)
		}
		if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
			return r, errors.New("FPM multipart trailing response data")
		}
		if m.Fixture != "vulnora-r2-fpm-v09941" {
			return r, errors.New("FPM multipart fixture mismatch")
		}
		if withFile {
			add(&r.TrackC, "fpm_multipart_inert_received", resp.StatusCode == 200 && m.Received, "Inert multipart file accepted by existing FPM fixture; contents are not verified; no native memory/CVE claim")
		} else {
			add(&r.TrackC, "fpm_multipart_missing_rejected", resp.StatusCode == 200 && !m.Received, "Missing multipart file reported absent by real FPM")
		}
	}
	return r, nil
}
func run(ctx context.Context, root, fpm, cgi, out string) error {
	f, e := baseURL(fpm, "18099")
	if e != nil {
		return fmt.Errorf("FPM endpoint: %w", e)
	}
	o, e := baseURL("http://127.0.0.1:18100", "18100")
	if e != nil {
		return fmt.Errorf("observable FPM endpoint: %w", e)
	}
	g, e := baseURL(cgi, "18101")
	if e != nil {
		return fmt.Errorf("CGI endpoint: %w", e)
	}
	h, e := hashFixtures(root)
	if e != nil {
		return e
	}
	r, e := evaluate(ctx, client(), f, o, g, h)
	if e != nil {
		return e
	}
	b, e := json.MarshalIndent(r, "", "  ")
	if e != nil {
		return e
	}
	if e = os.WriteFile(out, append(b, '\n'), 0600); e != nil {
		return e
	}
	for _, a := range append(append(append([]check{}, r.TrackA...), r.TrackB...), r.TrackC...) {
		if a.Status != "passed" {
			return errors.New("bounded fixture observations failed; report written")
		}
	}
	fmt.Printf("R2 dual-track: review_required (%d/%d scoped checks; %d requests; %d distinct FPM workers); %s\n", len(r.TrackA)+len(r.TrackB)+len(r.TrackC), len(r.TrackA)+len(r.TrackB)+len(r.TrackC), r.Requests, len(r.WorkerPIDs), out)
	return nil
}
func main() {
	root := flag.String("root", ".", "repository root")
	fpm := flag.String("fpm", "http://127.0.0.1:18099", "restricted FPM localhost fixture")
	cgi := flag.String("cgi", "http://127.0.0.1:18101", "PHP-CGI localhost fixture")
	out := flag.String("output", "r2-dual-v09946.json", "report path")
	flag.Parse()
	if e := run(context.Background(), *root, *fpm, *cgi, *out); e != nil {
		fmt.Fprintln(os.Stderr, "R2 dual-track rejected:", e)
		os.Exit(1)
	}
}
