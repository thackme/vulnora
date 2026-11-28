package main

import (
	"strings"
	"testing"

	"github.com/YOUR_USERNAME/php-assessment/internal/scanner"
)

const reconciliationXSSURL = "http://192.168.28.130/dvwa/vulnerabilities/xss_r/"

func confirmedBrowserXSS() scanner.Finding {
	return scanner.Finding{RuleID: "dvwa-automatic-browser-xss", VulnerabilityID: "php.reflected_xss_browser_bounded", Status: "confirmed", Parameter: "name", URL: reconciliationXSSURL, VerifiedEffect: "two browser markers", ExploitabilityStatus: "bounded_effect_verified"}
}
func potentialReflection(url, parameter string) scanner.Finding {
	return scanner.Finding{RuleID: "input-reflection", Name: "Reflected input (XSS requires further verification)", Status: "potential", Severity: "info", URL: url, Parameter: parameter, Evidence: "inert marker observed"}
}
func TestBrowserXSSReconcilesOnlySameEndpointAndParameter(t *testing.T) {
	proof := confirmedBrowserXSS()
	source := potentialReflection(reconciliationXSSURL, "name")
	report := &scanner.Report{Findings: []scanner.Finding{source, proof,
		potentialReflection("http://192.168.28.130/dvwa/vulnerabilities/xss_d/", "name"),
		potentialReflection(reconciliationXSSURL, "other"),
		potentialReflection("http://192.168.28.131/dvwa/vulnerabilities/xss_r/", "name"),
	}}
	reconcileDVWABrowserXSS(report)
	if len(report.Findings) != 4 || len(report.Observations) != 1 {
		t.Fatalf("findings=%d observations=%d", len(report.Findings), len(report.Observations))
	}
	if report.Findings[0].RuleID != proof.RuleID || report.Findings[0].Status != proof.Status || report.Findings[0].VerifiedEffect != proof.VerifiedEffect {
		t.Fatalf("confirmed proof changed: %+v", report.Findings[0])
	}
	o := report.Observations[0]
	if o.Status != "observed" || o.Evidence == "" || !strings.Contains(o.Evidence, source.Evidence) || o.CVSS != nil || o.VerifiedEffect != "" {
		t.Fatalf("reflection evidence lost/promoted: %+v", o)
	}
	reconcileDVWABrowserXSS(report)
	if len(report.Findings) != 4 || len(report.Observations) != 1 {
		t.Fatal("reconciliation is not idempotent")
	}
}
func TestBrowserXSSNoProofDoesNotSilencePotential(t *testing.T) {
	for _, failure := range []scanner.Finding{{}, {RuleID: "dvwa-automatic-browser-xss", VulnerabilityID: "php.reflected_xss_browser_bounded", Status: "potential", URL: reconciliationXSSURL, Parameter: "name"},
		{RuleID: "other", VulnerabilityID: "php.reflected_xss_browser_bounded", Status: "confirmed", URL: reconciliationXSSURL, Parameter: "name", VerifiedEffect: "not a browser proof", ExploitabilityStatus: "bounded_effect_verified"}} {
		report := &scanner.Report{Findings: []scanner.Finding{potentialReflection(reconciliationXSSURL, "name"), failure}}
		reconcileDVWABrowserXSS(report)
		if len(report.Findings) != 2 || len(report.Observations) != 0 {
			t.Fatalf("unverified proof suppressed potential: %+v", failure)
		}
	}
}
