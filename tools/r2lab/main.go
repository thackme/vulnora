// r2lab runs non-destructive PHP CLI-server tests bound to loopback only.
// It never tests exploitability or CGI worker-state behavior.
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
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type Check struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}
type Report struct {
	SchemaVersion int      `json:"schema_version"`
	Requirement   string   `json:"requirement"`
	Fixture       string   `json:"fixture"`
	Decision      string   `json:"decision"`
	Checks        []Check  `json:"checks"`
	Requests      int      `json:"requests"`
	FixtureSHA256 string   `json:"fixture_sha256"`
	Limitations   []string `json:"limitations"`
}
type runtimeInfo struct {
	SAPI            string `json:"sapi"`
	FileUploads     bool   `json:"file_uploads"`
	ProgressEnabled bool   `json:"progress_enabled"`
	ProgressCleanup bool   `json:"progress_cleanup"`
	ForceRedirect   bool   `json:"force_redirect"`
}
type uploadInfo struct {
	Received  bool `json:"received"`
	Error     *int `json:"error"`
	FileCount int  `json:"file_count"`
}

func client() *http.Client {
	return &http.Client{Timeout: 2 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }}
}
func getJSON(ctx context.Context, c *http.Client, endpoint string, out any) error {
	req, err := http.NewRequestWithContext(ctx, "GET", endpoint, nil)
	if err != nil {
		return err
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(out)
}
func postMultipart(ctx context.Context, c *http.Client, endpoint string) (uploadInfo, error) {
	var out uploadInfo
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	part, err := w.CreateFormFile("probe", "benign.txt")
	if err != nil {
		return out, err
	}
	if _, err = part.Write([]byte("R2-BENIGN-CONTROL")); err != nil {
		return out, err
	}
	if err = w.Close(); err != nil {
		return out, err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", endpoint, &buf)
	if err != nil {
		return out, err
	}
	req.Header.Set("Content-Type", w.FormDataContentType())
	resp, err := c.Do(req)
	if err != nil {
		return out, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return out, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	err = json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&out)
	return out, err
}
func listenLocal() (net.Listener, error) { return net.Listen("tcp", "127.0.0.1:0") }
func runOne(ctx context.Context, php, fixture string, uploads, progress, cleanup bool) ([]Check, int, error) {
	// Reserved port is closed immediately before spawn; readiness checks ensure the expected fixture responds.
	tempFixture, err := os.MkdirTemp("", "vulnora-r2-")
	if err != nil {
		return nil, 0, err
	}
	defer os.RemoveAll(tempFixture)

	data, err := os.ReadFile(filepath.Join(fixture, "index.php"))
	if err != nil {
		return nil, 0, err
	}

	if err := os.WriteFile(filepath.Join(tempFixture, "index.php"), data, 0600); err != nil {
		return nil, 0, err
	}
	fixture = tempFixture

	ln, err := listenLocal()
	if err != nil {
		return nil, 0, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	b := func(x bool) string {
		if x {
			return "1"
		}
		return "0"
	}
	cmd := exec.CommandContext(ctx, php, "-d", "file_uploads="+b(uploads), "-d", "session.upload_progress.enabled="+b(progress), "-d", "session.upload_progress.cleanup="+b(cleanup), "-S", "127.0.0.1:"+strconv.Itoa(port), "-t", fixture, filepath.Join(fixture, "index.php"))
	// Avoid exposing server logs; include a small diagnostic only on startup failure.
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return nil, 0, err
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	base := "http://127.0.0.1:" + strconv.Itoa(port)
	c := client()
	// PHP can announce "started" before its request handler is responsive,
	// especially on loaded Windows CI runners. Use a bounded deadline instead
	// of a fixed number of attempts, and retain the last HTTP error for diagnosis.
	readinessClient := &http.Client{
		Timeout: 750 * time.Millisecond,
		Transport: &http.Transport{Proxy: nil},
	}
	defer readinessClient.CloseIdleConnections()
	var rt runtimeInfo
	var lastReadyErr error
	ready := false
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if err := ctx.Err(); err != nil {
			return nil, 0, err
		}
		if lastReadyErr = getJSON(ctx, readinessClient, base+"/runtime", &rt); lastReadyErr == nil {
			ready = true
			break
		}
		select {
		case <-ctx.Done():
			return nil, 0, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	if !ready {
		return nil, 0, fmt.Errorf("fixture server did not become ready at %s (last probe: %v): %s",
			base, lastReadyErr, strings.TrimSpace(stderr.String()))
	}
	checks := []Check{}
	add := func(id string, pass bool, detail string) {
		status := "failed"
		if pass {
			status = "passed"
		}
		checks = append(checks, Check{id, status, detail})
	}
	suffix := "disabled"
	if uploads {
		suffix = "enabled"
	}
	add("sapi_"+suffix, rt.SAPI == "cli-server", "local CLI-server SAPI; not CGI/FPM validation")
	add("upload_setting_"+suffix, rt.FileUploads == uploads, fmt.Sprintf("file_uploads actual=%t expected=%t", rt.FileUploads, uploads))
	add("progress_setting_"+suffix, rt.ProgressEnabled == progress, "session.upload_progress.enabled matches fixture mode")
	add("cleanup_setting_"+suffix, rt.ProgressCleanup == cleanup, "session.upload_progress.cleanup matches fixture mode")
	up, err := postMultipart(ctx, c, base+"/multipart")
	if err != nil {
		return checks, 2, err
	}
	add("multipart_"+suffix, up.Received == uploads, "benign multipart file was "+map[bool]string{true: "accepted", false: "not accepted"}[up.Received])
	return checks, 2, nil
}
func run(ctx context.Context, php, fixture, output string) error {
	fixture, err := filepath.Abs(fixture)
	if err != nil {
		return fmt.Errorf("resolve R2 fixture: %w", err)
	}
	st, err := os.Stat(fixture)
	if err != nil {
		return err
	}
	if !st.IsDir() {
		return errors.New("fixture must be a directory")
	}
	content, err := os.ReadFile(filepath.Join(fixture, "index.php"))
	if err != nil {
		return err
	}
	sum := sha256.Sum256(content)
	if _, err := exec.LookPath(php); err != nil {
		return fmt.Errorf("PHP CLI executable missing: %w", err)
	}
	r := Report{SchemaVersion: 1, Requirement: "R2", Fixture: "localhost_php_cli_server", Decision: "review_required", FixtureSHA256: hex.EncodeToString(sum[:]), Limitations: []string{
		"PHP's built-in CLI server is not PHP-CGI or FPM and cannot confirm CGI argument injection applicability.",
		"A multipart configuration control is not a memory safety, session state leakage, or worker isolation test.",
		"Positive/negative controls are restricted to file-upload and session-progress configuration on localhost.",
		"R2 remains incomplete until independently approved CGI/FPM, multi-worker, and advisory-specific evidence is reviewed.",
	}}
	for _, mode := range []struct{ u, p, c bool }{{false, false, true}, {true, true, false}} {
		checks, n, e := runOne(ctx, php, fixture, mode.u, mode.p, mode.c)
		r.Checks = append(r.Checks, checks...)
		r.Requests += n
		if e != nil {
			return fmt.Errorf("fixture test failed: %w", e)
		}
	}
	for _, check := range r.Checks {
		if check.Status != "passed" {
			r.Decision = "failed_scoped"
			break
		}
	}
	if r.Decision != "failed_scoped" {
		r.Decision = "passed_scoped"
	}
	out, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(output, append(out, '\n'), 0600); err != nil {
		return err
	}
	fmt.Printf("R2 CLI fixture: %s (%d/%d passed; %d assessment requests). R2 release review still required.\n", r.Decision, countPass(r.Checks), len(r.Checks), r.Requests)
	if r.Decision != "passed_scoped" {
		return errors.New("scoped fixture check failed")
	}
	return nil
}
func countPass(items []Check) int {
	n := 0
	for _, x := range items {
		if x.Status == "passed" {
			n++
		}
	}
	return n
}
func main() {
	php := flag.String("php", "php", "PHP CLI executable")
	fixture := flag.String("fixture", "lab/r2", "local fixture directory")
	out := flag.String("output", "r2-lab-report.json", "output report")
	flag.Parse()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := run(ctx, *php, *fixture, *out); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
