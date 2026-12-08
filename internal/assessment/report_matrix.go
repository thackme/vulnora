package assessment

import (
	"net/url"
	"strconv"
	"strings"
)

// MatrixRow is an additive presentation of source evidence, not a new finding.
type MatrixRow struct {
	Reference                string         `json:"reference"`
	Group                    string         `json:"group"`
	Category                 string         `json:"category"`
	Endpoint                 string         `json:"endpoint"`
	Parameter                string         `json:"parameter,omitempty"`
	Classification           string         `json:"classification"`
	Severity                 string         `json:"severity"`
	RiskReview               string         `json:"risk_review"`
	RiskLevel                string         `json:"risk_level"`
	RiskBasis                string         `json:"risk_basis"`
	ImpactScope              string         `json:"impact_scope"`
	CVSS                     *CVSSRating    `json:"cvss,omitempty"`
	CVSSNotScoredReason      string         `json:"cvss_not_scored_reason,omitempty"`
	PriorityScore            *PriorityScore `json:"priority_score,omitempty"`
	VerifiedEffect           string         `json:"verified_effect,omitempty"`
	Confidence               string         `json:"confidence"`
	CWE                      string         `json:"cwe,omitempty"`
	CWEName                  string         `json:"cwe_name,omitempty"`
	OWASP                    string         `json:"owasp,omitempty"`
	MappingBasis             string         `json:"mapping_basis"`
	TaxonomyNotAssignedReason string       `json:"taxonomy_not_assigned_reason,omitempty"`
	Exploitability           string         `json:"exploitability"`
	ExploitabilityStatus     string         `json:"exploitability_status"`
	ExploitabilityAssessment string         `json:"exploitability_assessment"`
	SourceExploitability     string         `json:"source_exploitability,omitempty"`
	ConfidenceBasis          string         `json:"confidence_basis"`
	Evidence                 string         `json:"evidence"`
	Sources                  string         `json:"sources"`
	Remediation              string         `json:"remediation"`
	Limitations              string         `json:"limitations"`
}

// controlledTraversalFixture disambiguates the R7 file-parameter canary from
// the R1 include/require canary. Taxonomy describes the documented weakness,
// not proof of additional file access or broader exploitability.
func controlledTraversalFixture(e EvidenceEntry) bool {
	if !strings.EqualFold(strings.TrimSpace(e.Parameter), "file") {
		return false
	}
	u, err := url.Parse(e.Endpoint)
	return err == nil && strings.EqualFold(u.Path, "/traversal-vulnerable.php")
}

func taxonomy(e EvidenceEntry) (string, string) {
	const injection = "A05:2025 Injection"
	const misconfiguration = "A02:2025 Security Misconfiguration"
	const accessControl = "A01:2025 Broken Access Control"
	const insecureDesign = "A06:2025 Insecure Design"
	if strings.HasPrefix(e.EvidenceOrigin, "imported_third_party_") {
		return e.CWE, owaspForCWE(e.CWE)
	}
	switch e.VulnerabilityID {
	case "php.controlled_command_injection", "php.command_injection":
		return "CWE-78", injection
	case "php.sql_boolean_injection", "php.sql_injection_bounded_sqlite_lab":
		return "CWE-89", injection
	case "php.path_traversal_bounded_document_root_escape":
		return "CWE-22", accessControl
	case "php.file_path_control":
		if controlledTraversalFixture(e) {
			return "CWE-22", accessControl
		}
		return "CWE-98", injection
	case "php.browser_verified_xss":
		return "CWE-79", injection
	case "php.reflected_xss_browser_bounded":
		// Only the validated Chromium/Playwright DOM execution finding merits
		// a specific XSS weakness; HTTP reflection-only signals do not.
		if isConfirmed(e.Classification) &&
			strings.EqualFold(strings.TrimSpace(e.Category), "Browser-executed reflected XSS in authorized DVWA lab") {
			return "CWE-79", injection
		}
		return "", ""
	case "php.unsafe_object_deserialization":
		return "CWE-502", "A08:2025 Software or Data Integrity Failures"
	case "php.executable_upload":
		// Only a fixed harmless script executed in the approved loopback lab.
		return "CWE-434", insecureDesign
	case "php.upload_extension_validation":
		// An inert unexpected extension is not proof of executable upload.
		// Map only a source-confirmed and specifically named allowlist flaw.
		if strings.EqualFold(e.Classification, "confirmed") &&
			strings.EqualFold(strings.TrimSpace(e.Category), "Unrestricted file-extension acceptance in authorized Mutillidae level-0 lab") {
			return "CWE-183", insecureDesign
		}
		return "", ""
	case "php.broken_object_authorization":
		return "CWE-639", accessControl
	case "php.configuration_exposure":
		// Do not turn a potential phpinfo guess into a confirmed disclosure.
		if strings.EqualFold(e.Classification, "confirmed") &&
			strings.EqualFold(e.Category, "Exposed PHP configuration page") {
			return "CWE-200", misconfiguration
		}
		return "", misconfiguration
	case "php.session_cookie_flags":
		// Directly observed Set-Cookie attributes.
		if strings.Contains(e.Evidence, "HttpOnly") {
			return "CWE-1004", "A07:2025 Authentication Failures"
		}
		if strings.Contains(e.Evidence, "Secure") {
			return "CWE-614", "A07:2025 Authentication Failures"
		}
		return "CWE-1275", "A07:2025 Authentication Failures"
	case "php.sql_injection_error_differential":
		return "CWE-89", injection
	case "php.path_traversal_generic_marker":
		return "CWE-22", accessControl
	case "php.technology_disclosure":
		// X-Powered-By / version identification alone is not specific enough.
		return "", misconfiguration
	}
	switch strings.ToLower(strings.TrimSpace(e.Category)) {
	case "exposed php configuration page":
		if strings.EqualFold(e.Classification, "confirmed") {
			return "CWE-200", misconfiguration
		}
		return "", misconfiguration
	case "controlled local file inclusion canary observed", "controlled file inclusion":
		if controlledTraversalFixture(e) {
			return "CWE-22", accessControl
		}
		return "CWE-98", injection
	case "controlled path traversal":
		return "CWE-22", accessControl
	case "command injection", "controlled command injection", "controlled php shell metacharacter interpretation in local lab",
		"bounded command interpretation in explicitly authorized dvwa low lab",
		"bounded command interpretation in owned loopback php fixture":
		return "CWE-78", injection
	case "controlled sqlite query manipulation verified in owned loopback php fixture", "sql injection":
		return "CWE-89", injection
	case "controlled php upload execution verified":
		if isConfirmed(e.Classification) {
			return "CWE-434", insecureDesign
		}
		return "", ""
	case "controlled cross-account authorization violation in owned php fixture":
		if isConfirmed(e.Classification) {
			return "CWE-639", accessControl
		}
		return "", ""
	case "reflected xss":
		return "CWE-79", injection
	case "browser-executed reflected xss in authorized dvwa lab":
		if isConfirmed(e.Classification) {
			return "CWE-79", injection
		}
		return "", ""
	case "php technology disclosure", "potentially exposed phpinfo page":
		return "", misconfiguration
	default:
		return "", ""
	}
}

// annotateEvidenceTaxonomy records indicative, evidence-scoped labels in the
// offline JSON. It never changes a source finding's status or impact.
func annotateEvidenceTaxonomy(entries []EvidenceEntry) {
	for i := range entries {
		cwe, owasp := taxonomy(entries[i])
		entries[i].CWE = cwe
		entries[i].CWEName = cweName(cwe)
		entries[i].OWASP = owasp
		entries[i].MappingBasis = ""
		if cwe != "" || owasp != "" {
			entries[i].MappingBasis = "indicative_taxonomy_not_additional_proof"
		}
	}
}

// FindingTaxonomy is the shared evidence-scoped mapping for raw scan JSON and
// offline reports. Missing weakness identifiers are explicit, not fabricated.
type FindingTaxonomy struct {
	CWE               string
	CWEName           string
	OWASP             string
	MappingBasis      string
	NotAssignedReason string
}

// AssessFindingTaxonomy makes the offline reporting taxonomy available to the
// scanner without duplicating or weakening the decision rules.
func AssessFindingTaxonomy(vulnerabilityID, category, classification, endpoint, parameter, evidence string) FindingTaxonomy {
	e := EvidenceEntry{
		VulnerabilityID: vulnerabilityID,
		Category: category,
		Classification: classification,
		Endpoint: endpoint,
		Parameter: parameter,
		Evidence: evidence,
	}
	cwe, owasp := taxonomy(e)
	result := FindingTaxonomy{CWE: cwe, CWEName: cweName(cwe), OWASP: owasp}
	if cwe != "" || owasp != "" {
		result.MappingBasis = "indicative_taxonomy_not_additional_proof"
	}
	if cwe == "" || owasp == "" {
		switch {
		case vulnerabilityID == "php.technology_disclosure" || strings.EqualFold(category, "PHP technology disclosure"):
			result.NotAssignedReason = "Technology/version header disclosure alone does not establish a specific CWE weakness; OWASP A02 is a configuration category, not proof of sensitive information exposure."
		case strings.EqualFold(category, "Reflected input (XSS requires further verification)"):
			result.NotAssignedReason = "Benign reflected input does not demonstrate XSS. HTML escaping was observed or script execution remains unverified; do not assign CWE-79 or OWASP Injection without stronger evidence."
		default:
			result.NotAssignedReason = "Available evidence does not support assigning both a specific CWE and OWASP category."
		}
	}
	return result
}

func (r UnifiedReport) Matrix() []MatrixRow {
	out := []MatrixRow{}
	groups := []struct {
		label, confidence string
		entries           []EvidenceEntry
	}{
		{"confirmed", "source_confirmed", r.Confirmed},
		{"potential", "heuristic_review_required", r.Potential},
		{"observation", "inconclusive_or_observed", r.Observations},
		{"negative_control", "scoped_non_demonstration", r.NegativeControls},
		{"manual", "operator_attested", r.ManualEvidence},
	}
	for _, g := range groups {
		for _, e := range g.entries {
			cwe, ow := taxonomy(e)
			basis := "unmapped"
			if cwe != "" || ow != "" {
				basis = "indicative_taxonomy_not_additional_proof"
			}
			severity := e.Severity
			if severity == "" {
				severity = "not_rated"
			}
			effect := e.Exploitability
			status, confidenceBasis := evidenceAssessment(g.label, e)
			if status != "source_described_effect" {
				effect = "not_established"
			}
			sources := strings.Join(e.SourceFiles, ", ")
			if sources == "" {
				sources = e.SourceFile
			}
			risk := "not_rated"
			if g.label == "confirmed" {
				risk = "source_severity_review_required"
			}
			if g.label == "potential" {
				risk = "validate_before_rating"
			}
			level, riskBasis := evidenceRisk(g.label, severity)
			if g.label == "confirmed" && status != "source_described_effect" && level != "not_rated" {
				riskBasis = "Source-confirmed finding and reported severity; exploitability is not established. Scope, business impact and risk require review."
			}
			impact := e.ImpactScope
			if impact == "" {
				impact = "Not established beyond source evidence"
			}
			verifiedEffect := ""
			if g.label == "confirmed" && status == "source_described_effect" {
				verifiedEffect = e.Exploitability
			}
			// The DVWA Low result's bounded proof is carried in its finding
			// category and verified workflow marker, not the exploitability
			// field. This does not establish broader command execution.
			if g.label == "confirmed" &&
				strings.EqualFold(e.Category, "Bounded command interpretation in explicitly authorized DVWA Low lab") &&
				strings.HasSuffix(strings.TrimRight(e.Endpoint, "/"), "/dvwa/vulnerabilities/exec") &&
				strings.Contains(strings.ToLower(e.Evidence), "workflow matched: verified") {
				verifiedEffect = "Approved DVWA Low workflow verified bounded shell separator interpretation; broader command execution and system access remain unverified"
			}
			// Prefer the explicit bounded-effect proof carried by a current
			// scanner report. Legacy reports still use the conservative
			// source-specific compatibility path above.
			if g.label == "confirmed" && e.VerifiedEffect != "" && e.ExploitabilityStatus == "bounded_effect_verified" {
				verifiedEffect = e.VerifiedEffect
			}
			assessmentLabel := exploitabilityPresentation(status, verifiedEffect, e)
			// This label describes only the bounded, source-verified result.
			// ExploitabilityStatus remains not_established for broader effects.
			if g.label == "confirmed" && verifiedEffect != "" && e.ExploitabilityStatus == "bounded_effect_verified" &&
				(e.Category == "Exposed PHP configuration page" || e.Category == "PHP diagnostic internal path disclosure" ||
					e.Category == "Controlled PHP upload execution verified" ||
					e.Category == "Controlled cross-account authorization violation in owned PHP fixture") {
				assessmentLabel = "Bounded effect verified"
			}
			if verifiedEffect != "" && status != "source_described_effect" {
				confidenceBasis = "Verified bounded effect documented by the source; further exploitation and broader security impact remain unestablished."
				impact = "Verified bounded behavior: " + verifiedEffect + "; broader impact not established"
				riskBasis = "Only the bounded behavior described by the evidence was verified. Business impact, additional prerequisites and unrestricted exploitation require separate validation."
			}
			priority := calculatePriorityScore(g.label, severity, verifiedEffect)
			out = append(out, MatrixRow{CVSS: e.CVSS, CVSSNotScoredReason: e.CVSSNotScoredReason, PriorityScore: priority, VerifiedEffect: verifiedEffect, ExploitabilityAssessment: assessmentLabel, Reference: g.label + ":" + strconv.Itoa(len(out)+1), Group: g.label, Category: e.Category, Endpoint: e.Endpoint, Parameter: e.Parameter, Classification: e.Classification, Severity: severity, RiskReview: risk, RiskLevel: level, RiskBasis: riskBasis, ImpactScope: impact, Confidence: g.confidence, CWE: cwe, CWEName: cweName(cwe), OWASP: ow, MappingBasis: basis, TaxonomyNotAssignedReason: AssessFindingTaxonomy(e.VulnerabilityID, e.Category, e.Classification, e.Endpoint, e.Parameter, e.Evidence).NotAssignedReason, Exploitability: effect, ExploitabilityStatus: status, SourceExploitability: e.Exploitability, ConfidenceBasis: confidenceBasis, Evidence: e.Evidence, Sources: sources, Remediation: e.Remediation, Limitations: e.Limitations})
		}
	}
	return out
}

// Source descriptions are preserved for review but cannot elevate unconfirmed evidence.
func evidenceAssessment(group string, e EvidenceEntry) (string, string) {
	switch group {
	case "confirmed":
		effect := strings.TrimSpace(e.Exploitability)
		if sourceDescribesDemonstratedEffect(effect) {
			return "source_described_effect", "Source classified the finding as confirmed; effect is source-described and limited to its documented scope."
		}
		return "not_established", "Source classified the finding as confirmed, but no explicit effect was supplied."
	case "potential":
		return "not_established", "Potential evidence requires independent validation of the finding and its impact."
	case "negative_control":
		return "not_established", "Only the configured control outcome is established, not absence of vulnerability."
	case "manual":
		return "not_established", "Operator attestation is not automated verification."
	default:
		return "not_established", "Observation or incomplete evidence does not establish a vulnerability or its effect."
	}
}

// evidenceRisk is a local, qualitative policy, not CVSS or a probability.
// Potential evidence remains explicitly provisional; scoped negative controls
// cannot lower risk for other endpoints or establish safety.
func evidenceRisk(group, severity string) (string, string) {
	if group != "confirmed" && group != "potential" {
		return "not_rated", "Evidence does not establish a finding; review source limitations."
	}
	level := strings.ToLower(strings.TrimSpace(severity))
	if level == "info" {
		level = "informational"
	}
	switch level {
	case "critical", "high", "medium", "low", "informational":
	default:
		return "not_rated", "Source impact severity unavailable; operator review required."
	}
	if group == "potential" {
		return "provisional_" + level, "Potential evidence and source severity; validate prerequisites and impact before accepting risk."
	}
	return level, "Source-confirmed evidence and reported severity; risk applies only to demonstrated scope. Business impact and environment require operator review."
}

// sourceDescribesDemonstratedEffect checks the source's exploitability label,
// not the finding status. A confirmed finding may still have unverified
// exploitability; preserving its raw label in SourceExploitability avoids
// silently promoting a negative or inconclusive result to a proven effect.
func sourceDescribesDemonstratedEffect(effect string) bool {
	normalized := strings.ToLower(strings.TrimSpace(effect))
	normalized = strings.NewReplacer("-", "_", " ", "_").Replace(normalized)
	switch normalized {
	case "", "none", "unknown", "unverified", "unproven", "potential", "possible", "inconclusive", "failed", "rejected", "pending", "review_required", "requires_review", "unconfirmed", "not_confirmed", "not_assessed", "not_established", "not_demonstrated", "not_observed", "not_verified", "no_finding", "assessed_no_finding", "applicability_observed", "result_observed", "observed", "not_applicable", "skipped", "false", "no":
		return false
	}
	// These prefixes are used for non-demonstration status strings with
	// optional detail, e.g. not_demonstrated_runtime_prerequisites.
	for _, prefix := range []string{"not_", "unverified_", "unknown_", "potential_", "possible_", "inconclusive_", "failed_", "pending_", "review_", "requires_review_", "unconfirmed_"} {
		if strings.HasPrefix(normalized, prefix) {
			return false
		}
	}
	return true
}

// exploitabilityPresentation is the concise, evidence-scoped human summary.
// It does not change the machine-readable exploitation status, nor convert a
// verified bounded behavior into proof of unrestricted compromise.
func exploitabilityPresentation(status, boundedEffect string, source EvidenceEntry) string {
	if boundedEffect != "" {
		if strings.EqualFold(source.Category, "Bounded command interpretation in explicitly authorized DVWA Low lab") &&
			strings.Contains(strings.ToLower(source.Evidence), "workflow matched: verified") &&
			strings.HasSuffix(strings.TrimRight(source.Endpoint, "/"), "/dvwa/vulnerabilities/exec") {
			return "Bounded effect verified"
		}
		return "Source-described bounded effect"
	}
	if status == "source_described_effect" {
		return "Source-described effect"
	}
	return "Not established"
}

// owaspForCWE gives an indicative OWASP Top 10 2025 category for CWEs
// reported by imported third-party tools. Unknown CWEs stay unmapped.
func owaspForCWE(cwe string) string {
	switch cwe {
	case "CWE-77", "CWE-78", "CWE-79", "CWE-89", "CWE-94", "CWE-95", "CWE-98", "CWE-564", "CWE-88":
		return "A05:2025 Injection"
	case "CWE-22", "CWE-23", "CWE-35", "CWE-284", "CWE-285", "CWE-639", "CWE-352", "CWE-73":
		return "A01:2025 Broken Access Control"
	case "CWE-287", "CWE-306", "CWE-307", "CWE-384", "CWE-521", "CWE-613", "CWE-614", "CWE-1004", "CWE-1275":
		return "A07:2025 Authentication Failures"
	case "CWE-16", "CWE-200", "CWE-209", "CWE-215", "CWE-497", "CWE-538", "CWE-548", "CWE-693", "CWE-1021":
		return "A02:2025 Security Misconfiguration"
	case "CWE-434":
		return "A06:2025 Insecure Design"
	case "CWE-502":
		return "A08:2025 Software or Data Integrity Failures"
	}
	return ""
}
