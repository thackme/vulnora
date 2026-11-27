package verification

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
)

// Fixed lab canary. A reflected string alone never verifies script execution.
const xssMarker = "VULNORA_XSS_EXEC_2026"
const xssPayload = `<script>document.documentElement.setAttribute("data-vulnora-executed","VULNORA_XSS_EXEC_2026");</script>`

func browserPath() (string, error) {
	if specified := os.Getenv("VULNORA_BROWSER_BIN"); specified != "" {
		p, err := exec.LookPath(specified)
		if err != nil {
			return "", fmt.Errorf("VULNORA_BROWSER_BIN: %w", err)
		}
		return p, nil
	}
	names := []string{"chromium", "chromium-browser", "google-chrome", "chrome", "msedge"}
	if runtime.GOOS == "windows" {
		names = []string{"msedge.exe", "chrome.exe", "chromium.exe"}
	}
	for _, name := range names {
		if p, e := exec.LookPath(name); e == nil {
			return p, nil
		}
	}
	if runtime.GOOS == "windows" {
		for _, root := range []string{os.Getenv("PROGRAMFILES"), os.Getenv("PROGRAMFILES(X86)"), os.Getenv("LOCALAPPDATA")} {
			for _, rel := range []string{`Google\Chrome\Application\chrome.exe`, `Microsoft\Edge\Application\msedge.exe`} {
				p := filepath.Join(root, rel)
				if root != "" {
					if st, e := os.Stat(p); e == nil && !st.IsDir() {
						return p, nil
					}
				}
			}
		}
	}
	return "", errors.New("Chrome, Edge, or Chromium not found; set VULNORA_BROWSER_BIN to an installed browser executable")
}

func labXSSURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.User != nil || u.Fragment != "" {
		return nil, errors.New("browser verifier only supports local HTTP test URLs")
	}
	host := u.Hostname()
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return nil, errors.New("browser verifier is restricted to IP-loopback fixtures")
	}
	if u.Path != "/xss-vulnerable.php" && u.Path != "/xss-secure.php" {
		return nil, errors.New("browser verifier only supports approved XSS lab fixtures")
	}
	if u.Port() == "" || (u.Port() != "8080" && u.Port() != "18935") {
		return nil, errors.New("browser verifier only supports the approved localhost test ports")
	}
	qs := u.Query()
	if len(qs) != 1 || len(qs["q"]) != 1 || qs.Get("q") != xssPayload {
		return nil, errors.New("browser verifier requires the exact fixed harmless canary script")
	}
	return u, nil
}

// BrowserXSSExecution opens a strictly limited loopback PHP fixture in a real
// headless browser. Confirmation requires an attribute on the HTML root that
// can only be set by executing the fixed harmless script. It does not capture
// cookies, call external services, or execute arbitrary user-defined scripts.
func BrowserXSSExecution(s contract.Step, values map[string]any, _ contract.Fetch, ctx context.Context) (any, error) {
	probe, ok := values[s.Input].(contract.Response)
	if !ok {
		return nil, errors.New("browser verification requires a prior HTTP response")
	}
	u, err := labXSSURL(probe.URL)
	if err != nil {
		return nil, err
	}
	if probe.Status != 200 || probe.Method != "GET" {
		return false, nil
	}
	if s.Value != xssMarker || s.Parameter != "q" {
		return nil, errors.New("invalid browser proof configuration")
	}
	exe, err := browserPath()
	if err != nil {
		return nil, err
	}
	profile, err := os.MkdirTemp("", "vulnora-xss-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(profile)
	timeout, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	args := []string{"--headless", "--disable-gpu", "--no-first-run", "--no-default-browser-check", "--disable-extensions", "--disable-background-networking", "--disable-sync", "--disable-features=MediaRouter", "--disable-dev-shm-usage", "--user-data-dir=" + profile, "--dump-dom", u.String()}
	if runtime.GOOS != "windows" {
		args = append([]string{"--no-sandbox"}, args...)
	}
	cmd := exec.CommandContext(timeout, exe, args...)
	output, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("headless browser failed: %w", err)
	}
	html := string(output)
	// Attribute must be attached to the root html element, not simply reflected
	// inside a script tag or plaintext response.
	re := regexp.MustCompile(`(?is)<html\b[^>]*\bdata-vulnora-executed\s*=\s*["']` + xssMarker + `["'][^>]*>`)
	return re.MatchString(html) && strings.Contains(probe.Body, xssMarker), nil
}
