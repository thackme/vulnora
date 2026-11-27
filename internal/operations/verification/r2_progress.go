package verification

import (
	"bytes"
	"context"
	"errors"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
)

// R2SessionProgress observes an explicitly approved local PHP fixture's
// multipart handling and session.upload_progress configuration. It does NOT
// establish upload-progress race behavior, memory corruption, or exploitability.
func R2SessionProgress(step contract.Step, _ map[string]any, _ contract.Fetch, ctx context.Context) (any, error) {
	if step.Value != "config_probe" || step.Input != "" || step.Path != "" || step.Body != "" || step.Parameter != "" || step.Method != "" || step.AuthContext != "" {
		return nil, errors.New("invalid fixed R2 progress operation")
	}
	cfg, ok := contract.R2ProgressSettingsFrom(ctx)
	if !ok || !cfg.Approved {
		return nil, errors.New("R2 progress fixture requires explicit authorization")
	}
	u, err := url.Parse(cfg.URL)
	if err != nil || u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "/r2-session-progress.php" || u.Host == "" {
		return nil, errors.New("invalid exact R2 progress fixture")
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil || !ip.IsLoopback() {
		return nil, errors.New("R2 progress fixture must use literal loopback IP")
	}
	d := contract.R2ProgressDiagnostic{Outcome: "inconclusive", Reason: "R2 configuration evidence unavailable"}
	defer func() { contract.PublishR2Progress(ctx, d) }()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	if err := writer.WriteField("probe", "vulnora-r2"); err != nil {
		return nil, err
	}
	file, err := writer.CreateFormFile("file", "vulnora-r2.txt")
	if err != nil {
		return nil, err
	}
	if _, err := io.WriteString(file, "VULNORA_R2_INERT"); err != nil {
		return nil, err
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	if body.Len() > 4096 {
		return nil, errors.New("R2 multipart request exceeds 4 KiB")
	}
	timeout := cfg.Timeout
	if timeout < time.Second || timeout > 15*time.Second {
		timeout = 5 * time.Second
	}
	req, err := http.NewRequestWithContext(ctx, "POST", u.String(), &body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", writer.FormDataContentType())
	// No auth/session cookies, redirects, proxy, or response body retention.
	client := &http.Client{Timeout: timeout, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	d.Requests = 1
	res, err := client.Do(req)
	if err != nil {
		d.Reason = "bounded R2 multipart request failed"
		return nil, nil
	}
	defer res.Body.Close()
	d.HTTPStatus = res.StatusCode
	if res.StatusCode != http.StatusOK || res.Header.Get("X-Vulnora-R2-Fixture") != "1" || res.Header.Get("X-Vulnora-R2-Multipart") != "received" {
		d.Reason = "approved fixture response or multipart receipt not established"
		return nil, nil
	}
	switch res.Header.Get("X-Vulnora-R2-Progress-Enabled") {
	case "1":
		d.Outcome = "observed"
		d.Reason = "fixture reports session.upload_progress.enabled=1 and inert multipart receipt; no memory or session-race exploitability demonstrated"
		return true, nil
	case "0":
		d.Outcome = "not_observed"
		d.Reason = "fixture reports session.upload_progress.enabled=0 and inert multipart receipt; no vulnerability demonstrated"
		return false, nil
	default:
		d.Reason = "fixture session upload-progress configuration unavailable"
		return nil, nil
	}
}
