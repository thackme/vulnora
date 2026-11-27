package verification

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
)

func TestBrowserXSSInputRestrictions(t *testing.T) {
	good := "http://127.0.0.1:8080/xss-vulnerable.php?q=" + url.QueryEscape(xssPayload)
	cases := []string{
		"https://127.0.0.1:8080/xss-vulnerable.php?q=" + url.QueryEscape(xssPayload),
		"http://example.com:8080/xss-vulnerable.php?q=" + url.QueryEscape(xssPayload),
		"http://127.0.0.1:8080/admin.php?q=" + url.QueryEscape(xssPayload),
		"http://127.0.0.1:8080/xss-vulnerable.php?q=" + url.QueryEscape("hi"),
		"http://127.0.0.1:8080/xss-vulnerable.php?q=" + url.QueryEscape(xssPayload) + "&extra=1",
		"http://127.0.0.1:9999/xss-vulnerable.php?q=" + url.QueryEscape(xssPayload),
	}
	if _, err := labXSSURL(good); err != nil {
		t.Fatalf("valid loopback lab URL rejected: %v", err)
	}
	for _, raw := range cases {
		if _, err := labXSSURL(raw); err == nil {
			t.Errorf("unsafe browser URL accepted: %s", raw)
		}
	}
}

func TestBrowserXSSExecutionRequiresRenderedRootAttribute(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake executable is POSIX shell")
	}
	dir := t.TempDir()
	fake := filepath.Join(dir, "fake-browser")
	// Mimic browser DOM output, never execute JavaScript in the Go verifier.
	script := `#!/bin/sh
printf '%s\n' '<!doctype html><html data-vulnora-executed="VULNORA_XSS_EXEC_2026"><head></head><body>ok</body></html>'
`
	if err := os.WriteFile(fake, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VULNORA_BROWSER_BIN", fake)
	path := "http://127.0.0.1:8080/xss-vulnerable.php?q=" + url.QueryEscape(xssPayload)
	values := map[string]any{"probe": contract.Response{URL: path, Status: 200, Method: "GET", Headers: http.Header{}, Body: "<html>" + xssPayload + "</html>"}}
	step := contract.Step{Input: "probe", Parameter: "q", Value: xssMarker}
	result, err := BrowserXSSExecution(step, values, nil, context.Background())
	if err != nil || result != true {
		t.Fatalf("expected DOM proof, got %v, %v", result, err)
	}
	script = `#!/bin/sh
printf '%s\n' '<!doctype html><html><body><script>document.documentElement.setAttribute("data-vulnora-executed","VULNORA_XSS_EXEC_2026")</script></body></html>'
`
	if err := os.WriteFile(fake, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	result, err = BrowserXSSExecution(step, values, nil, context.Background())
	if err != nil || result != false {
		t.Fatalf("reflected script without DOM effect must not count: %v, %v", result, err)
	}
	values["probe"] = contract.Response{URL: strings.Replace(path, "xss-vulnerable", "xss-secure", 1), Status: 200, Method: "GET", Body: "encoded and no marker"}
	result, err = BrowserXSSExecution(step, values, nil, context.Background())
	if err != nil || result != false {
		t.Fatalf("secure response cannot match: %v, %v", result, err)
	}
}
