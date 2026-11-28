package assessment

import (
	"net/url"
	"strings"
)

// This is an offline reporting reconciliation for *older* combined DVWA JSON
// files. The original source file and its SHA256 are never modified.
func sameSourceDVWAXSSEndpoint(a, b string) bool {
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

// move only a same-source, same-route, same-input reflection potential to the
// observation ledger after an explicitly recorded bounded browser XSS proof.
// No cross-report/session assumptions, no inferred browser execution.
func reconcileSourceDVWAXSS(s *sourceReport) {
	if s == nil || s.Status != "completed" {
		return
	}
	proofs := make([]finding, 0, 1)
	for _, f := range s.Findings {
		if f.RuleID == "dvwa-automatic-browser-xss" && f.VulnerabilityID == "php.reflected_xss_browser_bounded" &&
			f.Status == "confirmed" && f.Parameter == "name" && sameSourceDVWAXSSEndpoint(f.URL, f.URL) &&
			f.VerifiedEffect != "" && f.ExploitabilityStatus == "bounded_effect_verified" {
			proofs = append(proofs, f)
		}
	}
	if len(proofs) == 0 {
		return
	}
	kept := make([]finding, 0, len(s.Findings))
	for _, f := range s.Findings {
		match := f.RuleID == "input-reflection" && f.Status == "potential" &&
			f.Name == "Reflected input (XSS requires further verification)" && f.Parameter == "name"
		if match {
			match = false
			for _, proof := range proofs {
				if sameSourceDVWAXSSEndpoint(f.URL, proof.URL) {
					match = true
					break
				}
			}
		}
		if !match {
			kept = append(kept, f)
			continue
		}
		f.Name = "Reflected input — supporting browser-confirmed XSS evidence"
		f.Status = "observed"
		f.VulnerabilityID = ""
		f.VerifiedEffect = ""
		f.ExploitabilityStatus = ""
		f.CVSS = nil
		f.CVSSNotScoredReason = ""
		f.Evidence += "; reflection was initially triaged without script execution; subsequent approved Chromium controls separately confirmed browser execution"
		f.Description = "Supporting reflection-only triage evidence, not an independent vulnerability or an additional XSS finding."
		s.Observations = append(s.Observations, f)
	}
	s.Findings = kept
}
