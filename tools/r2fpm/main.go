// r2fpm verifies bounded, local PHP-FPM deployment controls; never probes arbitrary targets.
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
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const fixtureID = "vulnora-r2-fpm-v09941"

type check struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}
type modeReport struct {
	Mode            string  `json:"mode"`
	SAPI            string  `json:"sapi"`
	WorkersObserved int     `json:"distinct_workers_observed"`
	WorkerIDs       []int   `json:"worker_pids"`
	Checks          []check `json:"checks"`
}
type report struct {
	SchemaVersion int               `json:"schema_version"`
	Requirement   string            `json:"requirement"`
	Decision      string            `json:"decision"`
	Runtime       string            `json:"runtime"`
	FixtureSHA256 map[string]string `json:"fixture_sha256"`
	Requests      int               `json:"requests"`
	Modes         []modeReport      `json:"modes"`
	Limitations   []string          `json:"limitations"`
}
type runtime struct {
	FixtureID string `json:"fixture_id"`
	SAPI      string `json:"sapi"`
	Uploads   bool   `json:"file_uploads"`
	Progress  bool   `json:"progress_enabled"`
	Cleanup   bool   `json:"progress_cleanup"`
}
type upload struct {
	FixtureID string `json:"fixture_id"`
	Received  bool   `json:"received"`
}
type worker struct {
	FixtureID string `json:"fixture_id"`
	PID       int    `json:"worker_pid"`
}

func localURL(raw string) (string, error) {
	u, e := url.Parse(raw)
	if e != nil {
		return "", e
	}
	if u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", errors.New("only local HTTP base URLs are allowed")
	}
	h := u.Hostname()
	if h != "127.0.0.1" {
		return "", errors.New("must use literal 127.0.0.1 (no DNS or remote hosts)")
	}
	if u.Port() == "" {
		return "", errors.New("explicit loopback port required")
	}
	if _, e = net.LookupPort("tcp", u.Port()); e != nil {
		return "", e
	}
	return strings.TrimSuffix(u.String(), "/"), nil
}
func client() *http.Client {
	return &http.Client{Timeout: 4 * time.Second, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
func readJSON(ctx context.Context, c *http.Client, method, endpoint, contentType string, body io.Reader, target any) error {
	req, e := http.NewRequestWithContext(ctx, method, endpoint, body)
	if e != nil {
		return e
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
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
		return errors.New("response exceeds bound")
	}
	return json.Unmarshal(data, target)
}
func multipartProbe(ctx context.Context, c *http.Client, base string) (upload, error) {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	p, e := w.CreateFormFile("probe", "benign.txt")
	if e != nil {
		return upload{}, e
	}
	_, e = p.Write([]byte("VULNORA-FPM-BENIGN"))
	if e != nil {
		return upload{}, e
	}
	if e = w.Close(); e != nil {
		return upload{}, e
	}
	var x upload
	e = readJSON(ctx, c, "POST", base+"/multipart.php", w.FormDataContentType(), &buf, &x)
	return x, e
}
func assess(ctx context.Context, base, name string, enabled bool) (modeReport, int, error) {
	result := modeReport{Mode: name, Checks: []check{}}
	add := func(id string, valid bool, detail string) {
		status := "failed"
		if valid {
			status = "passed"
		}
		result.Checks = append(result.Checks, check{ID: name + "_" + id, Status: status, Detail: detail})
	}
	c := client()
	var rt runtime
	if e := readJSON(ctx, c, "GET", base+"/runtime.php", "", nil, &rt); e != nil {
		return result, 1, e
	}
	if rt.FixtureID != fixtureID {
		return result, 1, errors.New("fixture identity mismatch")
	}
	result.SAPI = rt.SAPI
	add("fpm_sapi", rt.SAPI == "fpm-fcgi", "actual FPM SAPI, not CGI argument processing")
	add("uploads", rt.Uploads == enabled, "file_uploads matches expected fixture mode")
	add("progress", rt.Progress == enabled, "session.upload_progress.enabled matches fixture mode")
	add("cleanup", rt.Cleanup != enabled, "session.upload_progress.cleanup matches opposite control mode")
	up, e := multipartProbe(ctx, c, base)
	if e != nil {
		return result, 2, e
	}
	if up.FixtureID != fixtureID {
		return result, 2, errors.New("multipart fixture identity mismatch")
	}
	add("multipart", up.Received == enabled, "benign upload behavior matches mode; uploaded file is not retained")
	const workers = 4
	var wg sync.WaitGroup
	var mu sync.Mutex
	ids := map[int]bool{}
	errs := []error{}
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var w worker
			e := readJSON(ctx, client(), "GET", base+"/worker.php", "", nil, &w)
			mu.Lock()
			defer mu.Unlock()
			if e != nil {
				errs = append(errs, e)
			} else if w.FixtureID != fixtureID || w.PID <= 0 {
				errs = append(errs, errors.New("invalid worker fixture reply"))
			} else {
				ids[w.PID] = true
			}
		}()
	}
	wg.Wait()
	if len(errs) > 0 {
		return result, 2 + workers, errs[0]
	}
	for id := range ids {
		result.WorkerIDs = append(result.WorkerIDs, id)
	} // Distinct worker count is observational and not an isolation or memory-safety proof.
	result.WorkersObserved = len(ids)
	add("worker_observation", len(ids) > 0, "bounded concurrent request observations; distinct PIDs do not prove state isolation")
	return result, 2 + workers, nil
}
func hashes(dir string) (map[string]string, error) {
	files := []string{"compose.yaml", "nginx/default.conf", "fpm/restricted.ini", "fpm/observable.ini", "fpm/pool.conf", "app/runtime.php", "app/multipart.php", "app/worker.php"}
	out := map[string]string{}
	for _, f := range files {
		b, e := os.ReadFile(filepath.Join(dir, filepath.FromSlash(f)))
		if e != nil {
			return nil, e
		}
		s := sha256.Sum256(b)
		out[f] = hex.EncodeToString(s[:])
	}
	return out, nil
}
func run(ctx context.Context, fixture, first, second, output string) error {
	a, e := localURL(first)
	if e != nil {
		return e
	}
	b, e := localURL(second)
	if e != nil {
		return e
	}
	if a == b {
		return errors.New("two distinct local ports are required")
	}
	hs, e := hashes(fixture)
	if e != nil {
		return e
	}
	r := report{SchemaVersion: 1, Requirement: "R2", Decision: "review_required", Runtime: "php-fpm behind nginx (local Docker fixture)", FixtureSHA256: hs, Limitations: []string{"The Docker PHP-FPM fixture does not execute php-cgi and cannot establish CGI argument-injection exposure.", "Observing multiple FPM worker PIDs does not prove stale state, absence of memory corruption, or worker isolation.", "Multipart setting and acceptance controls do not validate memory corruption or advisory-specific exploitability.", "Only loopback Docker fixture endpoints are allowed. No authorization to test a real deployment is implied.", "R2 and v1.0.0 acceptance remain review_required pending separate evidence and human review."}}
	for _, m := range []struct {
		name, base string
		enabled    bool
	}{{"restricted", a, false}, {"observable", b, true}} {
		v, n, e := assess(ctx, m.base, m.name, m.enabled)
		r.Requests += n
		r.Modes = append(r.Modes, v)
		if e != nil {
			return fmt.Errorf("%s fixture failed: %w", m.name, e)
		}
	}
	passed, total := 0, 0
	for _, m := range r.Modes {
		for _, ch := range m.Checks {
			total++
			if ch.Status == "passed" {
				passed++
			}
		}
	}
	if passed == total {
		r.Decision = "passed_scoped"
	} else {
		r.Decision = "failed_scoped"
	}
	buf, e := json.MarshalIndent(r, "", "  ")
	if e != nil {
		return e
	}
	if e = os.WriteFile(output, append(buf, '\n'), 0600); e != nil {
		return e
	}
	fmt.Printf("R2 real FPM fixture: %s (%d/%d checks; %d requests). Release review still required.\n", r.Decision, passed, total, r.Requests)
	if r.Decision != "passed_scoped" {
		return errors.New("scoped FPM checks failed")
	}
	return nil
}
func main() {
	fixture := flag.String("fixture", "lab/r2fpm", "fixture root")
	restricted := flag.String("restricted", "http://127.0.0.1:18099", "restricted local Nginx port")
	observable := flag.String("observable", "http://127.0.0.1:18100", "observable local Nginx port")
	output := flag.String("output", "r2-fpm-v09941.json", "report JSON")
	flag.Parse()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if e := run(ctx, *fixture, *restricted, *observable, *output); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
