package scanner

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type r3ExecutionProof struct{ Outcome, Reason string }

// verifyR3FixedExecution is deliberately restricted to the single disposable
// loopback fixture and a literal no-command PHP script. Never generalize this
// to arbitrary uploads, hostnames, paths, payloads or execution markers.
func verifyR3FixedExecution(ctx context.Context, client *http.Client, action, executionURL, marker string, timeout time.Duration, countGet, countPost func()) r3ExecutionProof {
	invalid := r3ExecutionProof{"not_assessed", "fixed execution requires exact approved loopback lab fixture and marker"}
	a, e1 := url.Parse(action)
	u, e2 := url.Parse(executionURL)
	if e1 != nil || e2 != nil || a == nil || u == nil || a.Scheme != "http" || u.Scheme != "http" || a.Host != u.Host || (a.Hostname() != "127.0.0.1" && a.Hostname() != "::1") || a.Path != "/upload-vulnerable/upload.php" || u.Path != "/upload-vulnerable/received/vulnora-r3-exec.php" || a.User != nil || u.User != nil || a.RawQuery != "" || u.RawQuery != "" || a.Fragment != "" || u.Fragment != "" || marker != "VULNORA_R3_FIXED_PHP_EXECUTED" {
		return invalid
	}
	safe := *client
	safe.Jar = nil
	safe.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	do := func(method, endpoint, contentType string, body io.Reader, count func()) (int, string, error) {
		r, err := http.NewRequestWithContext(ctx, method, endpoint, body)
		if err != nil {
			return 0, "", err
		}
		r.Header.Set("User-Agent", "vulnora/0.13 (authorized security assessment)")
		if contentType != "" {
			r.Header.Set("Content-Type", contentType)
		}
		count()
		response, err := safe.Do(r)
		if err != nil {
			return 0, "", err
		}
		defer response.Body.Close()
		b, err := io.ReadAll(io.LimitReader(response.Body, 4096))
		return response.StatusCode, string(b), err
	}
	_ = timeout // Context and shared client enforce the pre-existing scanner timeout.
	status, body, err := do("GET", executionURL, "", nil, countGet)
	if err != nil {
		return r3ExecutionProof{"inconclusive", "fixed PHP execution baseline GET failed (network or request error); verify the approved loopback PHP server is running"}
	}
	if status != 404 || strings.Contains(body, marker) {
		if status == 200 && strings.Contains(body, marker) {
			return r3ExecutionProof{"inconclusive", "fixed PHP execution baseline already contains the execution marker (HTTP 200); reset the actual served disposable lab before scanning"}
		}
		return r3ExecutionProof{"inconclusive", fmt.Sprintf("fixed PHP execution baseline returned HTTP %d, expected HTTP 404; check the process serving port 8080 and its document root", status)}
	}
	var upload bytes.Buffer
	writer := multipart.NewWriter(&upload)
	part, err := writer.CreateFormFile("file", "vulnora-r3-exec.php")
	if err != nil {
		return invalid
	}
	_, err = io.WriteString(part, "<?php echo 'VULNORA_R3_FIXED_PHP_EXECUTED';\n")
	if err != nil || writer.Close() != nil {
		return invalid
	}
	status, body, err = do("POST", action, writer.FormDataContentType(), &upload, countPost)
	if err != nil || status != 200 || !strings.Contains(body, "VULNORA_UPLOAD_ACCEPTED") {
		return r3ExecutionProof{"inconclusive", "fixed script upload not accepted; no execution proof"}
	}
	status, body, err = do("GET", executionURL, "", nil, countGet)
	if err != nil || status != 200 || strings.TrimSpace(body) != marker {
		return r3ExecutionProof{"inconclusive", "execution marker absent, response differs, or PHP source returned"}
	}
	return r3ExecutionProof{"fixed_script_execution_observed", "fixed inert PHP script executed in explicitly approved loopback fixture after absent-before-upload baseline"}
}
