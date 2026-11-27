package verification

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
)

// P368: verify the actual JavaScript side effect in a real browser, rather
// than trusting a reflected string or a mocked browser's DOM output.
// Uses only the operator's fixed loopback port and harmless canary.
func TestP368BrowserXSSRealBrowserPositiveAndSecureNegative(t *testing.T) {
	exe, err := browserPath()
	if err != nil {
		t.Skipf("real browser not installed: %v", err)
	}
	t.Setenv("VULNORA_BROWSER_BIN", exe)
	// A browser executable on PATH is not necessarily runnable in a restricted
	// CI/container environment. Probe the actual headless runtime before the
	// integration assertion; never treat an unavailable browser as a pass.
	probeCtx, cancelProbe := context.WithTimeout(context.Background(), 7*time.Second)
	probeArgs := []string{"--headless", "--disable-gpu", "--disable-dev-shm-usage", "--dump-dom", "about:blank"}
	if runtime.GOOS != "windows" {
		probeArgs = append([]string{"--no-sandbox"}, probeArgs...)
	}
	probeCmd := exec.CommandContext(probeCtx, exe, probeArgs...)
	_, probeErr := probeCmd.Output()
	cancelProbe()
	if probeErr != nil {
		t.Skipf("real headless browser cannot start in this environment: %v", probeErr)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:18935")
	if err != nil {
		t.Skipf("isolated fixed browser lab port unavailable: %v", err)
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/xss-vulnerable.php" && r.URL.Path != "/xss-secure.php" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=UTF-8")
		q := r.URL.Query().Get("q")
		if r.URL.Path == "/xss-secure.php" {
			// The marker appears in the HTML as escaped text, never executable JS.
			q = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(q)
		}
		fmt.Fprintf(w, "<!doctype html><html><head><title>Local XSS fixture</title></head><body><div>%s</div></body></html>", q)
	})
	server := &http.Server{Handler: handler}
	done := make(chan struct{})
	go func() { defer close(done); _ = server.Serve(ln) }()
	t.Cleanup(func() { _ = server.Close(); <-done })
	step := contract.Step{Input: "probe", Parameter: "q", Value: xssMarker}
	for _, tc := range []struct {
		name, path string
		want       bool
	}{
		{"script-executes", "/xss-vulnerable.php", true},
		{"escaped-reflection-not-execution", "/xss-secure.php", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := "http://127.0.0.1:18935" + tc.path + "?q=" + url.QueryEscape(xssPayload)
			// Prior scanner response contains the marker in both cases. The browser
			// must distinguish executable markup from safe escaped reflection.
			vals := map[string]any{"probe": contract.Response{URL: raw, Method: "GET", Status: 200, Body: xssPayload}}
			ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
			defer cancel()
			got, err := BrowserXSSExecution(step, vals, nil, ctx)
			if err != nil {
				t.Fatalf("real browser verification failed: %v", err)
			}
			if got != tc.want {
				t.Fatalf("browser execution = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestP368BrowserXSSFailClosedGuards(t *testing.T) {
	base := "http://127.0.0.1:18935/xss-vulnerable.php?q=" + url.QueryEscape(xssPayload)
	step := contract.Step{Input: "probe", Parameter: "q", Value: xssMarker}
	valid := contract.Response{URL: base, Method: "GET", Status: 200, Body: xssPayload}
	cases := []struct {
		name     string
		step     contract.Step
		response any
		wantErr  bool
	}{
		{"missing-prior-response", step, nil, true},
		{"external-url", step, contract.Response{URL: "http://example.com:18935/xss-vulnerable.php?q=" + url.QueryEscape(xssPayload), Method: "GET", Status: 200, Body: xssPayload}, true},
		{"wrong-method", step, contract.Response{URL: base, Method: "POST", Status: 200, Body: xssPayload}, false},
		{"non-success-status", step, contract.Response{URL: base, Method: "GET", Status: 404, Body: xssPayload}, false},
		{"incorrect-proof-marker", contract.Step{Input: "probe", Parameter: "q", Value: "not-the-fixed-marker"}, valid, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := BrowserXSSExecution(tc.step, map[string]any{"probe": tc.response}, nil, context.Background())
			if tc.wantErr != (err != nil) {
				t.Fatalf("error %v, expected error=%v", err, tc.wantErr)
			}
			if !tc.wantErr && got != false {
				t.Fatalf("expected false, got %v", got)
			}
		})
	}
}

func TestP368BrowserXSSMissingBrowserFailsClosed(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "browser-does-not-exist")
	t.Setenv("VULNORA_BROWSER_BIN", missing)
	_, err := browserPath()
	if err == nil {
		t.Fatal("missing explicit browser path accepted")
	}
	if !errors.Is(err, os.ErrNotExist) && !strings.Contains(err.Error(), "executable file") {
		t.Fatalf("unexpected missing binary error: %v", err)
	}
}
