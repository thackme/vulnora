package scanner

import (
	"net"
	"net/url"

	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
)

// mutillidaeR3ExtensionFinding converts ONLY the completed, mutually corroborating
// level-0 inert upload controls into a finding. The effect is an extension-policy
// failure, not a demonstration of PHP execution, shell access, or an externally
// reachable stored upload. No response body, temp path or cookie is exported.
func mutillidaeR3ExtensionFinding(d contract.MutillidaeUploadDiagnostic, a ParameterAssessment) (Finding, bool) {
	if a.Workflow != "r3-mutillidae-upload-bounded" ||
		a.Outcome != "unrestricted_extension_acceptance_observed" ||
		a.Method != "POST" || a.Parameter != "filename" ||
		d.Requests != 3 || d.SecurityLevel != "0" ||
		d.Positive != "accepted_observed" || d.Negative != "accepted_observed" {
		return Finding{}, false
	}
	u, err := url.Parse(a.URL)
	if err != nil || u == nil || u.Scheme != "http" ||
		u.User != nil || u.Fragment != "" || u.Path != "/mutillidae/index.php" ||
		u.RawQuery != "page=upload-file.php" {
		return Finding{}, false
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil || ip.To4() == nil || (!ip.IsPrivate() && !ip.IsLoopback()) {
		return Finding{}, false
	}
	return Finding{
		Kind:                 "finding",
		RuleID:               "r3-mutillidae-upload-bounded",
		VulnerabilityID:      "php.upload_extension_validation",
		Name:                 "Unrestricted file-extension acceptance in authorized Mutillidae level-0 lab",
		Severity:             "low",
		Status:               "confirmed",
		URL:                  a.URL,
		Parameter:            "filename",
		Evidence:             "Three-request approved control: verified level 0; inert PNG .png and .invalidext uploads each returned a filename-specific server file-moved confirmation",
		VerifiedEffect:       "The authorized upload handler accepted inert PNG content under both the allowed .png extension and the unexpected .invalidext extension",
		ExploitabilityStatus: "bounded_effect_verified",
		CVSSNotScoredReason:  "No verified file retrieval, execution, storage exposure, or downstream security impact; extension acceptance alone does not support a CVSS base score",
		Description:          "The level-0 upload handler accepted a file bearing an unexpected filename extension. This establishes lax server-side extension validation in the authorized training lab, not that an executable file was accepted or reachable.",
		Remediation:          "Enforce a server-side extension allowlist with content validation, store uploads outside web-executable directories, and restrict access to uploaded files.",
	}, true
}
