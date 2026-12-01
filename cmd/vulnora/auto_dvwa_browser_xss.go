package main

// Browser execution is an explicitly approved, bounded DVWA-only complement to
// the Go HTTP scanner. It never executes on arbitrary applications or targets.
// The browser probe uses fixed DOM markers; no cookies, screenshots, or response
// bodies are imported into Vulnora evidence.
import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/YOUR_USERNAME/php-assessment/internal/scanner"
)

const browserXSSRequestCap = 7

type dvwaBrowserProbe struct {
	Name             string `json:"name"`
	DOMMarkerMatched bool   `json:"dom_marker_matched"`
}
type dvwaBrowserFinding struct {
	Category         string `json:"category"`
	Status           string `json:"status"`
	AffectedEndpoint string `json:"affected_endpoint"`
	Parameter        string `json:"parameter"`
	Evidence         string `json:"evidence"`
	Remediation      string `json:"remediation"`
}
type dvwaBrowserResult struct {
	Target                 string               `json:"target"`
	Status                 string               `json:"status"`
	Assessment             string               `json:"assessment"`
	Authentication         string               `json:"authentication"`
	SecurityLevel          string               `json:"security_level"`
	SecurityVerifiedBefore bool                 `json:"security_verified_before"`
	SecurityVerifiedAfter  bool                 `json:"security_verified_after"`
	Endpoint               string               `json:"endpoint"`
	Parameter              string               `json:"parameter"`
	EvidenceOrigin         string               `json:"evidence_origin"`
	Reason                 string               `json:"reason"`
	BrowserRequests        int                  `json:"browser_requests"`
	Requests               int                  `json:"requests"`
	Probes                 []dvwaBrowserProbe   `json:"probes"`
	Findings               []dvwaBrowserFinding `json:"findings"`
}

func appendAutoDVWABrowserNotAssessed(report *scanner.Report, reason string) {
	report.ParameterAssessments = append(report.ParameterAssessments, scanner.ParameterAssessment{
		Workflow: "dvwa-automatic-browser-xss", Method: "GET", URL: report.Target + "vulnerabilities/xss_r/",
		Parameter: "name", Outcome: "not_assessed", Reason: reason,
	})
	report.Stats.WorkflowsSkipped++
}

// validateDVWABrowserEvidence rejects mismatched, incomplete or over-budget
// browser attestations; the Node implementation is a local checked-in script.
func validateDVWABrowserEvidence(raw []byte, target, level string) (dvwaBrowserResult, error) {
	var r dvwaBrowserResult
	if len(raw) == 0 || len(raw) > 64*1024 || json.Unmarshal(raw, &r) != nil {
		return r, errors.New("invalid or missing browser evidence")
	}
	if r.Target != target || r.Endpoint != target+"vulnerabilities/xss_r/" ||
		r.Parameter != "name" || r.SecurityLevel != level ||
		r.EvidenceOrigin != "automated_browser_playwright" ||
		r.BrowserRequests < 0 || r.BrowserRequests > browserXSSRequestCap ||
		r.Requests < 0 || r.Requests > browserXSSRequestCap {
		return r, errors.New("browser evidence scope or HTTP budget mismatch")
	}
	if r.Status != "completed" {
		return r, nil // incomplete probe remains inconclusive
	}
	if r.Authentication != "authenticated_verified" || !r.SecurityVerifiedBefore || !r.SecurityVerifiedAfter ||
		r.BrowserRequests != browserXSSRequestCap || r.Requests != browserXSSRequestCap {
		return r, errors.New("browser security checks or navigation budget incomplete")
	}
	switch r.Assessment {
	case "not_demonstrated":
		return r, nil
	case "confirmed_browser_xss_execution":
		// Independent positive markers and both clean baselines are mandatory.
		names := []string{"baseline", "dom_a", "dom_b", "baseline_repeat"}
		if len(r.Probes) != len(names) || len(r.Findings) != 1 {
			return r, errors.New("browser positive controls incomplete")
		}
		for i, name := range names {
			if r.Probes[i].Name != name || !r.Probes[i].DOMMarkerMatched {
				return r, errors.New("browser positive and negative controls do not match")
			}
		}
		f := r.Findings[0]
		if f.Category != "Reflected XSS" || f.Status != "confirmed_in_approved_lab" ||
			f.AffectedEndpoint != r.Endpoint || f.Parameter != "name" {
			return r, errors.New("browser result finding inconsistent with controls")
		}
		return r, nil
	default:
		return r, errors.New("unrecognized browser assessment classification")
	}
}

// runDVWABrowserRunner is the only subprocess boundary. Do not invoke a shell;
// argv contains only a validated fixed private-lab URL and env-variable name.
// Browser script is required to suppress all non-navigation network requests.
func runDVWABrowserRunner(ctx context.Context, target, cookieEnv, level string, timeout time.Duration) (dvwaBrowserResult, error) {
	var empty dvwaBrowserResult
	if strings.TrimSpace(cookieEnv) == "" {
		return empty, errors.New("browser verification requires session-cookie-env")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		return empty, errors.New("Node.js is unavailable")
	}
	script := installedAsset(filepath.Join("tools", "dvwa-xss-browser.mjs"))
	if home := strings.TrimSpace(os.Getenv("VULNORA_BROWSER_HOME")); filepath.IsAbs(home) {
		candidate := filepath.Join(home, "dvwa-xss-browser.mjs")
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			script = candidate
		}
	}
	// A native Full installation keeps Playwright next to this executable
	// script under ProgramData so Node's ESM resolution finds its node_modules.
	if runtime.GOOS == "windows" && !filepath.IsAbs(os.Getenv("VULNORA_BROWSER_HOME")) {
		if pd := os.Getenv("ProgramData"); pd != "" {
			candidate := filepath.Join(pd, "Vulnora", "browser", "dvwa-xss-browser.mjs")
			if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
				script = candidate
			}
		}
	}
	stat, err := os.Stat(script)
	if err != nil || stat.IsDir() {
		return empty, errors.New("bundled DVWA Playwright script not found")
	}
	output, err := os.CreateTemp("", "vulnora-dvwa-browser-*.json")
	if err != nil {
		return empty, errors.New("cannot create browser evidence staging file")
	}
	path := output.Name()
	output.Close()
	defer os.Remove(path)
	// Seven at-most-twelve-second top-level navigations, plus browser startup.
	if timeout < time.Second {
		timeout = time.Second
	}
	if timeout > 15*time.Second {
		timeout = 15 * time.Second
	}
	deadlineCtx, cancel := context.WithTimeout(ctx, 7*timeout+20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(deadlineCtx, node, script,
		"--u", target, "--expected-security", level, "--cookie-env", cookieEnv,
		"--authorize-lab", "--active", "--output", path)
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard // do not echo browser exceptions or secrets
	runErr := cmd.Run()
	file, err := os.Open(path)
	if err != nil {
		return empty, errors.New("browser verification did not return evidence")
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, 64*1024+1))
	if err != nil {
		return empty, errors.New("browser evidence unreadable")
	}
	result, parseErr := validateDVWABrowserEvidence(raw, target, level)
	if parseErr != nil {
		return result, parseErr
	}
	if runErr != nil && result.Status == "completed" {
		return result, errors.New("browser process exited unsuccessfully")
	}
	return result, nil
}

func runAutomaticDVWABrowserXSS(ctx context.Context, report *scanner.Report, plan autoDVWAPlan, cookieEnv string, timeout time.Duration) {
	result, runErr := runDVWABrowserRunner(ctx, report.Target, cookieEnv, plan.Security, timeout)
	// Only a validated, capped count is credited. Even when browser startup
	// fails the reserved capacity was already withheld from the Go scanner.
	used := result.BrowserRequests
	if used < 0 || used > browserXSSRequestCap {
		used = 0
	}
	report.Stats.RequestsTotal += used
	report.Stats.ActiveRequests += used
	report.Stats.WorkflowRequests += used
	report.Stats.WorkflowHTTPGets += used
	item := scanner.ParameterAssessment{
		Workflow: "dvwa-automatic-browser-xss", Method: "GET", URL: report.Target + "vulnerabilities/xss_r/", Parameter: "name",
	}
	switch {
	case runErr != nil:
		item.Outcome = "inconclusive"
		item.Reason = "automated Chromium proof unavailable, invalid or over-budget; verify local Node.js/Playwright installation and browser logs separately"
	case result.Status != "completed":
		item.Outcome = "inconclusive"
		item.Reason = "browser or authentication pre/post checks incomplete; no script execution claim"
	case result.Assessment == "confirmed_browser_xss_execution":
		item.Outcome = "confirmed_browser_xss_execution"
		item.Reason = "two isolated DOM markers executed with two clean baseline controls and verified DVWA session/security pre/postflight"
		report.Findings = append(report.Findings, scanner.Finding{
			Kind: "finding", VulnerabilityID: "php.reflected_xss_browser_bounded", RuleID: "dvwa-automatic-browser-xss",
			Name: "Browser-executed reflected XSS in authorized DVWA lab", Severity: "medium", Status: "confirmed",
			URL: result.Endpoint, Parameter: "name", Evidence: "Two independent bounded DOM mutation markers executed in Chromium; repeatable clean baselines and security pre/postflight passed",
			VerifiedEffect:       "Fixed event-handler JavaScript mutated the DOM in isolated DVWA Low/High lab; no sensitive data accessed",
			ExploitabilityStatus: "bounded_effect_verified", CVSSNotScoredReason: "Only bounded DOM mutation proven; broader user impact and exploitability are unverified",
			Description: "Only the approved private DVWA reflected-name form; no cookie access, exfiltration, or arbitrary browser targets.",
			Remediation: "Apply context-sensitive HTML encoding and a restrictive Content Security Policy.",
		})
	default:
		item.Outcome = "not_demonstrated"
		item.Reason = "fixed browser DOM marker execution not demonstrated; not proof of XSS immunity"
	}
	report.ParameterAssessments = append(report.ParameterAssessments, item)
	if item.Outcome == "confirmed_browser_xss_execution" {
		// The new browser proof supersedes only the matching reflection-only
		// potential; keep its original signal in the observation ledger.
		reconcileDVWABrowserXSS(report)
	}
	if used > 0 {
		report.Stats.WorkflowsExecuted++
	} else {
		report.Stats.WorkflowsSkipped++
	}
}
