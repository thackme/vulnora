package main

import (
	"net/url"
	"strings"

	"github.com/YOUR_USERNAME/php-assessment/internal/scanner"
)

// sameDVWAXSSEndpoint matches the route, not query values. Input parameter
// identity is checked separately. It must never collapse distinct hosts/routes.
func sameDVWAXSSEndpoint(a, b string) bool {
	x, xe := url.Parse(a)
	y, ye := url.Parse(b)
	if xe != nil || ye != nil || x == nil || y == nil || x.User != nil || y.User != nil ||
		x.Scheme != "http" || y.Scheme != "http" || !strings.EqualFold(x.Host, y.Host) ||
		x.Fragment != "" || y.Fragment != "" {
		return false
	}
	return strings.TrimRight(x.EscapedPath(), "/") == "/dvwa/vulnerabilities/xss_r" &&
		strings.TrimRight(x.EscapedPath(), "/") == strings.TrimRight(y.EscapedPath(), "/")
}

// reconcileDVWABrowserXSS moves only the reflection-only potential finding on
// the *same* endpoint and parameter to supporting observations, and only after
// approved Chromium proof has generated the specific confirmed finding.
// Evidence and parameter assessments are kept intact; no CVSS is promoted.
func reconcileDVWABrowserXSS(report *scanner.Report) {
	if report == nil {
		return
	}
	proofs := make([]scanner.Finding, 0, 1)
	for _, f := range report.Findings {
		if f.RuleID == "dvwa-automatic-browser-xss" && f.VulnerabilityID == "php.reflected_xss_browser_bounded" &&
			f.Status == "confirmed" && f.Parameter == "name" && sameDVWAXSSEndpoint(f.URL, f.URL) &&
			f.ExploitabilityStatus == "bounded_effect_verified" && f.VerifiedEffect != "" {
			proofs = append(proofs, f)
		}
	}
	if len(proofs) == 0 {
		return
	}
	kept := make([]scanner.Finding, 0, len(report.Findings))
	for _, f := range report.Findings {
		matched := f.RuleID == "input-reflection" && f.Status == "potential" &&
			f.Name == "Reflected input (XSS requires further verification)" && f.Parameter == "name"
		if matched {
			matched = false
			for _, proof := range proofs {
				if sameDVWAXSSEndpoint(f.URL, proof.URL) {
					matched = true
					break
				}
			}
		}
		if !matched {
			kept = append(kept, f)
			continue
		}
		f.Kind = "observation"
		f.Status = "observed"
		f.Name = "Reflected input — supporting browser-confirmed XSS evidence"
		f.VulnerabilityID = ""
		f.VerifiedEffect = ""
		f.ExploitabilityStatus = ""
		f.CVSS = nil
		f.CVSSNotScoredReason = ""
		f.Evidence += "; reflection was initially triaged without script execution; subsequent approved Chromium controls separately confirmed browser execution"
		f.Description = "Supporting reflection-only triage evidence, not an independent vulnerability or an additional XSS finding."
		report.Observations = append(report.Observations, f)
	}
	report.Findings = kept
}
