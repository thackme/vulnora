package assessment

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const ReportGeneratorVersion = "0.99.50"

// EvidenceEntry is a conservative synthesis of existing report evidence. No new probes are run.
type EvidenceEntry struct {
	VulnerabilityID      string      `json:"vulnerability_id,omitempty"`
	CWE                  string      `json:"cwe,omitempty"`
	CWEName              string      `json:"cwe_name,omitempty"`
	OWASP                string      `json:"owasp,omitempty"`
	MappingBasis         string      `json:"mapping_basis,omitempty"`
	Category             string      `json:"category"`
	Endpoint             string      `json:"endpoint,omitempty"`
	Parameter            string      `json:"parameter,omitempty"`
	Classification       string      `json:"classification"`
	EvidenceOrigin       string      `json:"evidence_origin"`
	SourceFile           string      `json:"source_file"`
	SourceFiles          []string    `json:"source_files,omitempty"`
	EvidenceCount        int         `json:"evidence_count,omitempty"`
	ImpactScope          string      `json:"impact_scope,omitempty"`
	CVSS                 *CVSSRating `json:"cvss,omitempty"`
	CVSSNotScoredReason  string      `json:"cvss_not_scored_reason,omitempty"`
	Evidence             string      `json:"evidence,omitempty"`
	Exploitability       string      `json:"exploitability,omitempty"`
	VerifiedEffect       string      `json:"verified_effect,omitempty"`
	ExploitabilityStatus string      `json:"exploitability_status,omitempty"`
	Severity             string      `json:"severity,omitempty"`
	Limitations          string      `json:"limitations,omitempty"`
	Remediation          string      `json:"remediation,omitempty"`
	SecurityLevel        string      `json:"security_level,omitempty"`
	Authentication       string      `json:"authentication,omitempty"`
}

type WorkflowLedgerEntry struct {
	ID                   string `json:"id"`
	Outcome              string `json:"outcome"`
	Reason               string `json:"reason"`
	Findings             int    `json:"findings"`
	ParameterAssessments int    `json:"parameter_assessments"`
	SourceFile           string `json:"source_file"`
}
type SourceSummary struct {
	File           string `json:"file"`
	SHA256         string `json:"sha256,omitempty"`
	Target         string `json:"target"`
	Assessment     string `json:"assessment,omitempty"`
	Status         string `json:"status"`
	SecurityLevel  string `json:"security_level,omitempty"`
	Authentication string `json:"authentication,omitempty"`
	Findings       int    `json:"findings"`
	Requests       int    `json:"requests,omitempty"`
}

type UnifiedReport struct {
	R3Assessments       []R3AssessmentRow        `json:"r3_assessments,omitempty"`
	WorkflowOutcomes    []WorkflowLedgerEntry    `json:"workflow_outcomes"`
	AdvisoryReview      []AdvisoryReviewRow      `json:"advisory_review"`
	CompatibilityReview []CompatibilityReviewRow `json:"application_compatibility_review"`
	Integrity           EvidenceIntegrity        `json:"evidence_integrity"`
	GeneratorVersion    string                   `json:"generator_version,omitempty"`
	GeneratedAt         string                   `json:"generated_at,omitempty"`
	Submission          SubmissionSummary        `json:"submission_summary"`
	AssessmentMatrix    []MatrixRow              `json:"assessment_matrix"`
	SchemaVersion       int                      `json:"schema_version"`
	ReportType          string                   `json:"report_type"`
	Mode                string                   `json:"mode"`
	Sources             []SourceSummary          `json:"sources"`
	Confirmed           []EvidenceEntry          `json:"confirmed_findings"`
	Potential           []EvidenceEntry          `json:"potential_findings"`
	Observations        []EvidenceEntry          `json:"observations"`
	NegativeControls    []EvidenceEntry          `json:"negative_controls"`
	ManualEvidence      []EvidenceEntry          `json:"manual_evidence"`
	NativeR2LabReviews  []NativeR2LabReview      `json:"r2_native_lab_reviews,omitempty"`
	Summary             map[string]int           `json:"summary"`
	Limitations         []string                 `json:"limitations"`
}

type finding struct {
	EvidenceRecords []struct {
		Operation                  string  `json:"operation"`
		PolicyOutcome              string  `json:"policy_outcome"`
		ExpectedAccess             string  `json:"expected_access"`
		TimeoutMode                string  `json:"timeout_mode"`
		TimeoutOutcome             string  `json:"timeout_outcome"`
		TimeoutReason              string  `json:"timeout_reason"`
		PolicySeconds              int     `json:"policy_seconds"`
		ElapsedSeconds             float64 `json:"elapsed_seconds"`
		HTTPStatus                 int     `json:"http_status"`
		BaselineStatus             int     `json:"baseline_status"`
		IntermediateStatus         int     `json:"intermediate_status"`
		IntermediateElapsedSeconds float64 `json:"intermediate_elapsed_seconds"`
	} `json:"evidence_records"`
	RuleID               string      `json:"rule_id"`
	VulnerabilityID      string      `json:"vulnerability_id"`
	Category             string      `json:"category"`
	Name                 string      `json:"name"`
	Status               string      `json:"status"`
	Severity             string      `json:"severity"`
	URL                  string      `json:"url"`
	AffectedEndpoint     string      `json:"affected_endpoint"`
	Parameter            string      `json:"parameter"`
	Evidence             string      `json:"evidence"`
	Exploitability       string      `json:"exploitability"`
	VerifiedEffect       string      `json:"verified_effect,omitempty"`
	ExploitabilityStatus string      `json:"exploitability_status,omitempty"`
	ImpactScope          string      `json:"impact_scope"`
	CVSS                 *CVSSRating `json:"cvss"`
	CVSSNotScoredReason  string      `json:"cvss_not_scored_reason,omitempty"`
	Limitations          string      `json:"limitations"`
	Description          string      `json:"description"`
	Remediation          string      `json:"remediation"`
	CWE                  string      `json:"cwe,omitempty"`
	OWASP                string      `json:"owasp,omitempty"`
	MappingBasis         string      `json:"mapping_basis,omitempty"`
	Area                 string      `json:"area,omitempty"`
}
type sourceReport struct {
	Errors             []string `json:"errors"`
	MutillidaeSecurity *struct {
		OriginalLevel string `json:"original_level"`
		VerifiedLevel string `json:"verified_level"`
		Status        string `json:"status"`
	} `json:"mutillidae_security"`
	R2NativeLab        *nativeR2LabSource `json:"r2_native_lab"`
	NativeR2Regression *struct {
		AdvisoryID           string `json:"advisory_id"`
		TestCommit           string `json:"test_commit"`
		AffectedVersion      string `json:"affected_version"`
		FixedVersion         string `json:"fixed_version"`
		AffectedResult       string `json:"affected_result"`
		FixedResult          string `json:"fixed_result"`
		AffectedLogSHA256    string `json:"affected_log_sha256"`
		FixedLogSHA256       string `json:"fixed_log_sha256"`
		DiffSHA256           string `json:"diff_sha256"`
		FailureDetail        string `json:"failure_detail"`
		NativeMemoryEffect   string `json:"native_memory_effect"`
		RemoteExploitability string `json:"remote_exploitability"`
	} `json:"native_r2_regression"`
	WorkflowOutcomes   []WorkflowLedgerEntry `json:"workflow_outcomes"`
	Forms              []uploadReviewForm    `json:"forms"`
	PHPVersionEvidence *struct {
		Status  string `json:"status"`
		Version string `json:"version"`
		Reason  string `json:"reason"`
	} `json:"php_version_evidence"`
	RuntimeEvidence []struct {
		Endpoint           string `json:"endpoint"`
		SAPI               string `json:"sapi"`
		Evidence           string `json:"evidence"`
		PrerequisiteReview string `json:"prerequisite_review"`
		Reviews            []struct {
			Area        string `json:"area"`
			Status      string `json:"status"`
			Evidence    string `json:"evidence"`
			Limitations string `json:"limitations"`
			Remediation string `json:"remediation"`
		} `json:"reviews"`
		Configuration []struct {
			Name           string `json:"name"`
			LocalValue     string `json:"local_value"`
			MasterValue    string `json:"master_value"`
			Status         string `json:"status"`
			Interpretation string `json:"interpretation"`
		} `json:"configuration"`
	} `json:"php_runtime_evidence"`
	AdvisoryCatalog *struct {
		Curated     int    `json:"curated_count"`
		Discovered  int    `json:"discovered_count"`
		Freshness   string `json:"freshness"`
		LastRefresh string `json:"last_successful_refresh"`
		EvaluatedAt string `json:"evaluated_at"`
	} `json:"advisory_catalog"`
	ComponentReviews []struct {
		Correlation string `json:"correlation"`
		InventorySHA256 string `json:"inventory_sha256"`
		InventoryKind string `json:"inventory_kind"`
		Component string `json:"component"`
		CVE string `json:"cve"`
		Version string `json:"version"`
		InventorySection string `json:"inventory_section"`
		VersionStatus string `json:"version_status"`
		PublishedCVSS *CVSSRating `json:"published_cvss"`
	} `json:"component_reviews"`
	Advisories []struct {
		ID             string      `json:"id"`
		Category       string      `json:"category"`
		Severity       string      `json:"severity"`
		VersionStatus  string      `json:"version_status"`
		ExposureStatus string      `json:"exposure_status"`
		Reason         string      `json:"reason"`
		Remediation    string      `json:"remediation"`
		Confidence     string      `json:"confidence"`
		CVSS           *CVSSRating `json:"cvss"`
		Conditions     []string    `json:"conditions_unverified"`
		References     []string    `json:"references"`
		R2Signals      []string    `json:"r2_signals"`
	} `json:"advisory_assessments"`
	DeploymentAssessments []struct {
		ID                   string `json:"id"`
		Runtime              string `json:"runtime"`
		Version              string `json:"observed_version"`
		VersionStatus        string `json:"version_status"`
		ExposureStatus       string `json:"exposure_status"`
		VendorPatchStatus    string `json:"vendor_patch_status"`
		Exploitability       string `json:"exploitability"`
		BinaryIdentity       string `json:"binary_identity"`
		Reason               string `json:"reason"`
		ProvenanceLimitation string `json:"provenance_limitation"`
	} `json:"deployment_assessments"`
	EvidenceOrigin           string    `json:"evidence_origin"`
	Target                   string    `json:"target"`
	Status                   string    `json:"status"`
	SecurityLevel            string    `json:"security_level"`
	SecurityVerifiedBefore   bool      `json:"security_verified_before"`
	SecurityVerifiedAfter    bool      `json:"security_verified_after"`
	Authentication           string    `json:"authentication"`
	AuthStatus               string    `json:"auth_status"`
	Assessment               string    `json:"assessment"`
	ExploitabilityAssessment string    `json:"exploitability_assessment"`
	Reason                   string    `json:"reason"`
	Endpoint                 string    `json:"endpoint"`
	Parameter                string    `json:"parameter"`
	Requests                 int       `json:"requests"`
	Findings                 []finding `json:"findings"`
	Observations             []finding `json:"observations"`
	BrowserProbes            []struct {
		Name              string `json:"name"`
		HTTPStatus        int    `json:"http_status"`
		DOMMarkerMatched  bool   `json:"dom_marker_matched"`
		DOMMarkerObserved bool   `json:"dom_marker_observed"`
	} `json:"probes"`
	ParameterAssessments []struct {
		Workflow  string `json:"workflow"`
		Method    string `json:"method"`
		URL       string `json:"url"`
		Parameter string `json:"parameter"`
		Outcome   string `json:"outcome"`
		Reason    string `json:"reason"`
	} `json:"parameter_assessments"`
	AssessmentResults []struct {
		SourceKind  string `json:"source_kind"`
		SourceID    string `json:"source_id"`
		Outcome     string `json:"outcome"`
		ResourceURL string `json:"resource_url"`
		Reason      string `json:"reason"`
	} `json:"assessment_results"`
}

// ManualProof must be explicitly supplied by an operator; it is never reclassified as an automated Vulnora finding.
type ManualProof struct {
	Category          string `json:"category"`
	Endpoint          string `json:"endpoint"`
	SecurityLevel     string `json:"security_level"`
	BrowserMarker     string `json:"browser_marker"`
	ObservedValue     string `json:"observed_value"`
	EvidenceReference string `json:"evidence_reference"`
	OperatorVerified  bool   `json:"operator_verified"`
}

func readJSON(path string, out any) error {
	_, err := readJSONHash(path, out)
	return err
}

func readJSONHash(path string, out any) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	if len(b) > 10<<20 {
		return "", errors.New("report exceeds 10 MB")
	}
	if err = json.Unmarshal(b, out); err != nil {
		return "", fmt.Errorf("invalid report %s: %w", filepath.Base(path), err)
	}
	return fmt.Sprintf("%x", sha256.Sum256(b)), nil
}
func canonicalCategory(f finding) string {
	if f.Category != "" {
		return f.Category
	}
	if f.Name != "" {
		return f.Name
	}
	if f.VulnerabilityID != "" {
		return f.VulnerabilityID
	}
	return "Unspecified security observation"
}
func isConfirmed(s string) bool {
	return s == "confirmed" || s == "confirmed_in_approved_lab" || s == "confirmed_raw_markup_reflection_in_approved_lab"
}
// UnifiedReportOptions controls which source scans may be aggregated.
type UnifiedReportOptions struct {
	// AllowPartial accepts scans whose status is "partial" (for example a
	// request ceiling or a workflow warning). The report states which
	// sources were partial and why, so incomplete coverage is never hidden.
	AllowPartial bool
}

func BuildUnifiedReport(paths []string, manualPath string) (UnifiedReport, error) {
	return BuildUnifiedReportWithOptions(paths, manualPath, UnifiedReportOptions{})
}

func BuildUnifiedReportWithOptions(paths []string, manualPath string, opts UnifiedReportOptions) (UnifiedReport, error) {
	r := UnifiedReport{GeneratorVersion: ReportGeneratorVersion, GeneratedAt: time.Now().UTC().Format(time.RFC3339), SchemaVersion: 2, ReportType: "php_vulnerability_evidence_summary", Mode: "offline_aggregation_no_network", Sources: []SourceSummary{}, Confirmed: []EvidenceEntry{}, Potential: []EvidenceEntry{}, Observations: []EvidenceEntry{}, NegativeControls: []EvidenceEntry{}, ManualEvidence: []EvidenceEntry{}, Limitations: []string{
		"Reports from independent targets and configurations are separate assessments; findings are not merged into a single live target.",
		"Confirmation and impact are limited to each source's stated verification scope; no new testing or exploitation is performed.",
		"A negative control means the configured test did not demonstrate the issue; it does not prove absence of vulnerabilities.",
		"Manually submitted browser evidence is operator-attested and is never counted as an automatically verified Vulnora finding.",
		"Legacy command, deserialization and loose-comparison reports without explicit controls remain inconclusive. Neither a filename nor absence of a finding establishes security.",
	}}
	if len(paths) == 0 {
		return r, errors.New("at least one -inputs JSON path is required")
	}
	seen := map[string]bool{}
	seenNames := map[string]bool{}
	for _, p := range paths {
		p = strings.TrimSpace(p)
		if p == "" {
			return r, errors.New("empty input path")
		}
		abs, err := filepath.Abs(p)
		if err != nil {
			return r, err
		}
		if seen[abs] {
			return r, fmt.Errorf("duplicate input path: %s", p)
		}
		seen[abs] = true
		var s sourceReport
		digest, err := readJSONHash(p, &s)
		if err != nil {
			return r, err
		}
		if s.Target == "" || s.Status == "" {
			return r, fmt.Errorf("%s is missing target or status", filepath.Base(p))
		}
		if s.Status == "partial" && opts.AllowPartial {
			note := fmt.Sprintf("%s is a PARTIAL scan: coverage is incomplete and absence of a finding means nothing for untested areas.", filepath.Base(p))
			if len(s.Errors) > 0 {
				note += " Reported issues: " + strings.Join(s.Errors, "; ")
			}
			r.Limitations = append(r.Limitations, note)
		} else if s.Status != "completed" {
			return r, fmt.Errorf("%s has non-completed status %q: cannot aggregate as completed evidence", filepath.Base(p), s.Status)
		}
		fn := filepath.Base(p)
		if seenNames[strings.ToLower(fn)] {
			return r, fmt.Errorf("duplicate report basename %q: rename a copy to preserve distinct source references", fn)
		}
		seenNames[strings.ToLower(fn)] = true
		origin := "automated_vulnora_report"
		if s.Assessment == "local_runtime_diagnostic" {
			if len(s.Findings) != 0 || s.EvidenceOrigin != "" || s.Target != "local PHP CLI (operator-owned)" || len(s.RuntimeEvidence) != 1 || s.RuntimeEvidence[0].SAPI != "cli" {
				return r, fmt.Errorf("%s has invalid local diagnostic scope", fn)
			}
			origin = "source_reported_local_cli_diagnostic"
		}
		if s.Assessment == "local_multipart_fixture" {
			const endpoint = "http://127.0.0.1:8080/runtime-multipart-review.php"
			if len(s.Findings) != 0 || s.EvidenceOrigin != "" || s.Target != endpoint || len(s.RuntimeEvidence) != 1 || s.RuntimeEvidence[0].Endpoint != endpoint || s.RuntimeEvidence[0].SAPI != "built-in http server" {
				return r, fmt.Errorf("%s has invalid local multipart scope", fn)
			}
			origin = "source_reported_local_multipart_fixture"
		}
		if s.Assessment == "local_upload_policy_fixture" {
			const endpoint = "http://127.0.0.1:8080/runtime-upload-review.php"
			if len(s.Findings) != 0 || s.EvidenceOrigin != "" || s.Target != endpoint || len(s.RuntimeEvidence) != 1 || s.RuntimeEvidence[0].Endpoint != endpoint || s.RuntimeEvidence[0].SAPI != "built-in http server" {
				return r, fmt.Errorf("%s has invalid local upload scope", fn)
			}
			origin = "source_reported_local_upload_policy_fixture"
		}
		if s.EvidenceOrigin != "" {
			if s.EvidenceOrigin != "automated_browser_playwright" {
				return r, fmt.Errorf("%s uses unsupported evidence_origin", fn)
			}
			if s.SecurityLevel != "low" && s.SecurityLevel != "high" {
				return r, fmt.Errorf("%s has unverified browser security level", fn)
			}
			if s.Authentication != "authenticated_verified" || !s.SecurityVerifiedBefore || !s.SecurityVerifiedAfter {
				return r, fmt.Errorf("%s lacks verified browser authentication and security checks", fn)
			}
			if s.Assessment != "confirmed_browser_xss_execution" && s.Assessment != "not_demonstrated" {
				return r, fmt.Errorf("%s has unsupported browser assessment", fn)
			}
			if len(s.BrowserProbes) != 4 || s.BrowserProbes[0].Name != "baseline" || s.BrowserProbes[1].Name != "dom_a" || s.BrowserProbes[2].Name != "dom_b" || s.BrowserProbes[3].Name != "baseline_repeat" {
				return r, fmt.Errorf("%s missing expected four browser control records", fn)
			}
			for _, bp := range s.BrowserProbes {
				if bp.HTTPStatus != 200 {
					return r, fmt.Errorf("%s browser control has invalid HTTP status", fn)
				}
			}
			if s.Assessment == "confirmed_browser_xss_execution" {
				if !s.BrowserProbes[0].DOMMarkerMatched || !s.BrowserProbes[1].DOMMarkerMatched || !s.BrowserProbes[2].DOMMarkerMatched || !s.BrowserProbes[3].DOMMarkerMatched ||
					s.BrowserProbes[0].DOMMarkerObserved || s.BrowserProbes[3].DOMMarkerObserved || !s.BrowserProbes[1].DOMMarkerObserved || !s.BrowserProbes[2].DOMMarkerObserved {
					return r, fmt.Errorf("%s browser confirmation controls do not establish DOM execution", fn)
				}
			}
			if s.Assessment == "confirmed_browser_xss_execution" && len(s.Findings) != 1 {
				return r, fmt.Errorf("%s browser confirmation missing unique XSS finding", fn)
			}
			if s.Assessment == "not_demonstrated" && len(s.Findings) != 0 {
				return r, fmt.Errorf("%s non-demonstration must not contain findings", fn)
			}
			origin = "source_reported_playwright_browser_automation"
		}
		if s.Assessment == "local_r2_worker_lifecycle_regression" {
			n := s.NativeR2Regression
			if n == nil || s.Target != "local PHP-FPM regression fixtures (8.3.36 vs 8.3.37)" ||
				s.EvidenceOrigin != "" || len(s.Findings) != 0 || len(s.Observations) != 0 ||
				n.AdvisoryID != "CVE-2026-129481" ||
				n.TestCommit != "e5f75febc8e5e843e298c254be11ba85d5109efe" ||
				n.AffectedVersion != "8.3.36" || n.FixedVersion != "8.3.37" ||
				n.AffectedResult != "failed" || n.FixedResult != "passed" ||
				n.NativeMemoryEffect != "not_established" || n.RemoteExploitability != "not_established" ||
				len(n.AffectedLogSHA256) != 64 || len(n.FixedLogSHA256) != 64 || len(n.DiffSHA256) != 64 {
				return r, fmt.Errorf("%s invalid native R2 regression evidence scope or claims", fn)
			}
			origin = "operator_supplied_upstream_php_fpm_regression_logs"
			r.Observations = append(r.Observations, EvidenceEntry{
				Category: "PHP-FPM worker shutdown security regression (CVE-2026-129481)",
				Endpoint: s.Target, Classification: "observed", EvidenceOrigin: origin,
				SourceFile: fn, SourceFiles: []string{fn}, EvidenceCount: 1,
				Evidence:       "Upstream FPM regression on official PHP 8.3.36 failed (1 failed, 0 passed); PHP 8.3.37 passed (0 failed, 1 passed). Affected-version .diff: " + n.FailureDetail + "; evidence SHA-256: affected=" + n.AffectedLogSHA256 + ", fixed=" + n.FixedLogSHA256 + ", diff=" + n.DiffSHA256,
				Exploitability: "not_established",
				Limitations:    "Local test-suite worker-lifecycle differential only. The original logs are operator-provided; hashes identify inputs, not their authenticity. No ASan use-after-free, remote exploitation, vendor backport or scanned-target effect is established.",
				Remediation:    "Use fixed upstream PHP release or vendor-patched package, validating deployment-specific backports.",
			})
		} else if s.NativeR2Regression != nil {
			return r, fmt.Errorf("%s native regression evidence must use its dedicated local lab assessment", fn)
		}
		auth := s.Authentication
		if auth == "" {
			auth = s.AuthStatus
		}
		r.CompatibilityReview = append(r.CompatibilityReview, compatibilityReview(fn, s.Target, auth, s.Forms, s.ParameterAssessments)...)
		r.R3Assessments = append(r.R3Assessments, buildR3Rows(fn, s, auth)...)
		r.addR2NativeLabReview(s.R2NativeLab, fn)
		r.Sources = append(r.Sources, SourceSummary{File: fn, SHA256: digest, Target: s.Target, Assessment: s.Assessment, Status: s.Status, SecurityLevel: s.SecurityLevel, Authentication: auth, Findings: len(s.Findings), Requests: s.Requests})
		// Source count and SHA256 above describe the unmodified input.
		// Only the derived evidence table is reconciled below.
		reconcileSourceDVWAXSS(&s)
		if v := s.PHPVersionEvidence; v != nil {
			status := v.Status
			if status != "observed" && status != "not_assessed" && status != "inconclusive" {
				status = "inconclusive"
			}
			detail := v.Reason
			if status == "observed" {
				detail = v.Version + ": " + detail
			}
			r.Observations = append(r.Observations, EvidenceEntry{Category: "PHP version reconciliation", Endpoint: s.Target, Classification: status, EvidenceOrigin: origin, SourceFile: fn, Evidence: detail, Exploitability: "not_established", Limitations: "Version disclosure does not establish installed security backports or exploitation.", Authentication: auth})
		}
		for _, item := range s.RuntimeEvidence {
			evidence := item.Evidence
			if item.PrerequisiteReview != "" {
				evidence += "; " + item.PrerequisiteReview
			}
			r.Observations = append(r.Observations, EvidenceEntry{Category: "PHP runtime disclosure", Endpoint: item.Endpoint, Classification: "observed", EvidenceOrigin: origin, SourceFile: fn, Evidence: evidence, Exploitability: "not_established", Limitations: "Self-reported SAPI; direct FastCGI reachability, patch status and vulnerable request conditions not verified.", Authentication: auth})
			for _, setting := range item.Configuration {
				status := setting.Status
				if status != "observed" && status != "not_assessed" && status != "inconclusive" {
					status = "inconclusive"
				}
				detail := "Configuration value not established"
				if status == "observed" {
					detail = "Disclosed local=" + setting.LocalValue + "; master=" + setting.MasterValue
				}
				r.Observations = append(r.Observations, EvidenceEntry{Category: "PHP configuration: " + setting.Name, Endpoint: item.Endpoint, Classification: status, EvidenceOrigin: origin, SourceFile: fn, Evidence: detail, Exploitability: "not_established", Limitations: setting.Interpretation, Authentication: auth})
			}
			for _, review := range item.Reviews {
				status := review.Status
				if status != "observed" && status != "not_assessed" && status != "inconclusive" {
					status = "inconclusive"
				}
				r.Observations = append(r.Observations, EvidenceEntry{Category: "PHP runtime review: " + review.Area, Endpoint: item.Endpoint, Classification: status, EvidenceOrigin: origin, SourceFile: fn, Evidence: review.Evidence, Exploitability: "not_established", Limitations: review.Limitations, Remediation: review.Remediation, Authentication: auth})
			}
		}
		if c := s.AdvisoryCatalog; c != nil {
			fresh := c.Freshness
			if fresh != "recent" && fresh != "stale" {
				fresh = "unknown"
			}
			r.Observations = append(r.Observations, EvidenceEntry{Category: "PHP advisory catalog freshness", Endpoint: s.Target, Classification: "observed", EvidenceOrigin: origin, SourceFile: fn, Evidence: fmt.Sprintf("Source snapshot: curated=%d; discovered=%d; freshness=%s; last successful refresh=%s; evaluated=%s", c.Curated, c.Discovered, fresh, c.LastRefresh, c.EvaluatedAt), Exploitability: "not_established", Limitations: "Refresh recency is measured at scan time; it does not establish complete catalog coverage or advisory accuracy.", Remediation: "Review vendor notices and refresh advisory metadata regularly.", Authentication: auth})
		}
		for _, item := range s.ComponentReviews {
			if item.Component != "phpunit/phpunit" || item.CVE != "CVE-2017-9841" {
				continue
			}
			exposure := "not_assessed"
			if item.VersionStatus == "upstream_affected_range" {
				exposure = "potential"
			}
			if item.VersionStatus == "outside_documented_affected_range" {
				exposure = "not_demonstrated"
			}
			limitation := "Operator-supplied Composer lockfile only; installation, target binding, web exposure and execution remain unverified."
			if item.InventoryKind == "composer_installed" {
				limitation = "Operator-supplied installation metadata only; package files, target binding, web exposure and execution remain unverified."
			}
			remediation := "Upgrade PHPUnit to a supported release and exclude development dependencies from production web roots."
			versionLabel := "declared version"
			if item.InventoryKind == "composer_installed" { versionLabel = "installed metadata version" }
			detail := fmt.Sprintf("Component %s; %s %q; inventory section %q; version status %q", item.Component, versionLabel, item.Version, item.InventorySection, item.VersionStatus)
			switch item.Correlation {
			case "single_inventory", "missing_counterpart", "unknown_version", "matching_versions", "version_conflict":
				detail += "; inventory correlation=" + item.Correlation
			}
			if (item.InventoryKind == "composer_lock" || item.InventoryKind == "composer_installed") && len(item.InventorySHA256) == 64 && strings.IndexFunc(item.InventorySHA256, func(r rune) bool { return !strings.ContainsRune("0123456789abcdef", r) }) == -1 {
				detail += "; inventory SHA-256=" + item.InventorySHA256
			}
			r.AdvisoryReview = append(r.AdvisoryReview, advisoryReview(fn, s.Target, item.CVE, item.VersionStatus, exposure, "critical", "low", detail, remediation, []string{limitation}, []string{"https://nvd.nist.gov/vuln/detail/CVE-2017-9841"}))
			e := EvidenceEntry{CWE: "CWE-94", CWEName: "Improper Control of Generation of Code", OWASP: "A05:2025", MappingBasis: "advisory weakness classification", Category: "Composer inventory advisory " + item.CVE, Parameter: item.InventoryKind, Endpoint: s.Target, Classification: "advisory_review", EvidenceOrigin: "operator_supplied_local_inventory", SourceFile: fn, SourceFiles: []string{fn}, EvidenceCount: 1, Evidence: detail, Exploitability: "not_established", Limitations: limitation, Remediation: remediation, Authentication: auth}
			if exposure == "potential" {
				e.Classification = "potential"
				e.Severity = "critical"
				e.CVSS = validatedCVSS(item.PublishedCVSS, true)
				r.Potential = append(r.Potential, e)
			} else {
				r.Observations = append(r.Observations, e)
			}
		}
		for _, item := range s.Advisories {
			if item.ID == "" {
				continue
			}
			r.AdvisoryReview = append(r.AdvisoryReview, advisoryReview(fn, s.Target, item.ID, item.VersionStatus, item.ExposureStatus, item.Severity, item.Confidence, item.Reason, item.Remediation, item.Conditions, item.References))
			category := "PHP advisory " + item.ID
			if item.Category == "php_runtime_memory_state" {
				category = "PHP runtime advisory " + item.ID
			} else if len(item.R2Signals) > 0 {
				category = "PHP runtime advisory " + item.ID + " (R2 signals: " + strings.Join(item.R2Signals, ", ") + ")"
			}
			e := EvidenceEntry{Category: category, Endpoint: s.Target, Classification: "advisory_review", EvidenceOrigin: origin, SourceFile: fn, SourceFiles: []string{fn}, EvidenceCount: 1, Evidence: item.VersionStatus + " / " + item.ExposureStatus + ": " + item.Reason, Exploitability: "not_established", Limitations: "Version applicability only; vendor backports and vulnerable runtime prerequisites remain unverified.", Remediation: item.Remediation, Authentication: auth, SecurityLevel: s.SecurityLevel}
			if item.ID == "CVE-2024-4577" {
				e.CWE = "CWE-78"
				e.CWEName = "Improper Neutralization of Special Elements used in an OS Command"
				e.OWASP = "A05:2025"
				e.MappingBasis = "advisory weakness classification"
			}
			if item.Confidence == "low" || item.Confidence == "medium" || item.Confidence == "high" {
				e.Evidence += "; source confidence=" + item.Confidence
			}
			if len(item.Conditions) > 0 {
				e.Limitations += " Unverified conditions: " + strings.Join(item.Conditions, "; ")
			}
			if len(item.References) > 0 {
				e.Evidence += "; source references: " + strings.Join(item.References, "; ")
			}
			if (item.Category == "php_runtime_memory_state" || item.Category == "php_cgi_argument_injection" || len(item.R2Signals) > 0) && item.ExposureStatus == "potential" && item.VersionStatus == "upstream_affected_range" {
				e.Classification = "potential"
				e.CVSS = validatedCVSS(item.CVSS, true)
				e.Severity = item.Severity
				r.Potential = append(r.Potential, e)
			} else {
				r.Observations = append(r.Observations, e)
			}
		}
		for _, item := range s.DeploymentAssessments {
			if item.ID == "" {
				return r, fmt.Errorf("%s deployment advisory missing ID", fn)
			}

			if item.VendorPatchStatus != "unverified" ||
				item.Exploitability != "not_established" ||
				item.BinaryIdentity != "sha256_recorded" {
				return r, fmt.Errorf("%s unsupported deployment security claim for %s", fn, item.ID)
			}

			switch item.VersionStatus {
			case "upstream_affected_range", "upstream_fixed_range", "unknown":
			default:
				return r, fmt.Errorf("%s invalid deployment version status for %s", fn, item.ID)
			}

			httpStatus := "not_present"

			for _, observed := range s.Advisories {
				if observed.ID == item.ID {
					httpStatus = observed.VersionStatus + " / " + observed.ExposureStatus
					break
				}
			}

			detail := fmt.Sprintf(
				"CVE=%s; runtime=%s; deployment PHP=%s; deployment version status=%s; HTTP-derived status=%s; vendor patch=%s; binary identity=%s",
				item.ID,
				item.Runtime,
				item.Version,
				item.VersionStatus,
				httpStatus,
				item.VendorPatchStatus,
				item.BinaryIdentity,
			)

			limitations := item.ProvenanceLimitation
			if limitations == "" {
				limitations = "Operator-associated deployment provenance does not authenticate patch installation or exploitability."
			}

			r.Observations = append(r.Observations, EvidenceEntry{
				Category:       "PHP deployment advisory " + item.ID,
				Endpoint:       s.Target,
				Classification: "advisory_review",
				EvidenceOrigin: "operator_bound_deployment_manifest",
				SourceFile:     fn,
				SourceFiles:    []string{fn},
				EvidenceCount:  1,
				Evidence:       detail,
				Exploitability: "not_established",
				Limitations:    limitations,
				Authentication: auth,
			})
		}
		for _, item := range s.WorkflowOutcomes {
			row := item
			row.SourceFile = fn

			if strings.TrimSpace(row.Reason) == "" {
				row.Reason = "Reason missing in source report; requires review"
			}

			if strings.TrimSpace(row.ID) == "" ||
				strings.TrimSpace(row.Outcome) == "" {
				return r, fmt.Errorf(
					"%s contains a workflow outcome without an ID or outcome",
					fn,
				)
			}

			r.WorkflowOutcomes = append(r.WorkflowOutcomes, row)
		}
		for _, f := range s.Findings {
			endpoint := f.AffectedEndpoint
			if endpoint == "" {
				endpoint = f.URL
			}
			f.CVSS, f.CVSSNotScoredReason = FindingCVSSDecision(CVSSFindingContext{
				Name: f.Name, Status: f.Status, Evidence: f.Evidence, Endpoint: endpoint,
				RuleID: f.RuleID, VerifiedEffect: f.VerifiedEffect, AuthStatus: auth,
			}, f.CVSS)
			if f.Status == "confirmed" && f.VerifiedEffect == "" && f.Name == "Exposed PHP configuration page" && strings.Contains(strings.ToLower(f.Evidence), "http 200") && strings.Contains(strings.ToLower(f.Evidence), "php version") && strings.Contains(strings.ToLower(f.Evidence), "phpinfo") {
				f.VerifiedEffect = "PHP configuration information was retrieved from an HTTP 200 phpinfo page; no further exploitation demonstrated"
				f.ExploitabilityStatus = "bounded_effect_verified"
			}
			e := EvidenceEntry{VerifiedEffect: f.VerifiedEffect, ExploitabilityStatus: f.ExploitabilityStatus, VulnerabilityID: f.VulnerabilityID, Category: canonicalCategory(f), Endpoint: endpoint, Parameter: f.Parameter, Classification: f.Status, EvidenceOrigin: origin, SourceFile: fn, Evidence: f.Evidence, Exploitability: f.Exploitability, ImpactScope: f.ImpactScope, CVSS: validatedCVSS(f.CVSS, false), CVSSNotScoredReason: f.CVSSNotScoredReason, Severity: f.Severity, Limitations: f.Limitations, Remediation: f.Remediation, SecurityLevel: s.SecurityLevel, Authentication: auth}
			if e.Limitations == "" {
				e.Limitations = f.Description
			}
			if e.Exploitability == "" {
				e.Exploitability = explicitBoundedEffect(f)
			}
			e.SourceFiles = []string{fn}
			e.EvidenceCount = 1
			if f.MappingBasis == WorkflowDeclaredBasis {
				e.CWE, e.OWASP, e.MappingBasis = f.CWE, f.OWASP, WorkflowDeclaredBasis
				if f.Area != "" {
					e.ImpactScope = f.Area
				}
			}
			switch {
			case isConfirmed(f.Status):
				r.Confirmed = append(r.Confirmed, e)
			case f.Status == "potential":
				r.Potential = append(r.Potential, e)
			default:
				r.Observations = append(r.Observations, e)
			}
		}
		// A dedicated DVWA result provides explicit assessment status independent of generic scan findings.
		if s.Assessment != "" && s.Assessment != "local_runtime_diagnostic" && s.Assessment != "local_multipart_fixture" && s.Assessment != "local_upload_policy_fixture" && s.Assessment != "local_r2_worker_lifecycle_regression" {
			e := EvidenceEntry{Category: dedicatedCategory(s.Endpoint), Endpoint: s.Endpoint, Parameter: s.Parameter, Classification: s.Assessment, EvidenceOrigin: origin, SourceFile: fn, Evidence: s.Reason, Exploitability: s.ExploitabilityAssessment, SecurityLevel: s.SecurityLevel, Authentication: auth}
			if s.Assessment == "not_demonstrated" || s.Assessment == "not_observed" {
				r.NegativeControls = append(r.NegativeControls, e)
			} else if len(s.Findings) == 0 || s.Assessment == "observed" {
				r.Observations = append(r.Observations, e)
			}
		} else if len(s.Findings) == 0 && len(s.Observations) == 0 && len(s.ParameterAssessments) == 0 && !knownSecureFixture(fn) { // Scan with zero findings isn't necessarily a negative control.
			r.Observations = append(r.Observations, EvidenceEntry{Category: "Assessment coverage", Classification: "no_reported_findings", EvidenceOrigin: "automated_vulnora_report", SourceFile: fn, Evidence: "No findings in completed report; no assertion of secure configuration."})
		}
		r.Observations = append(r.Observations, uploadFormReviews(s.Forms, fn, origin, auth)...)
		// Preserve scanner observations without promoting them to vulnerabilities.
		// Parameter records remain the preferred representation of the same workflow outcome.
		for _, f := range s.Observations {
			matched := false
			for _, pa := range s.ParameterAssessments {
				if f.RuleID != "" && f.RuleID == pa.Workflow && f.URL == pa.URL && pa.Outcome == "observed" {
					matched = true
					break
				}
			}
			if matched {
				continue
			}
			endpoint := f.AffectedEndpoint
			if endpoint == "" {
				endpoint = f.URL
			}
			classification := f.Status
			if classification != "observed" && classification != "inconclusive" && classification != "not_assessed" {
				classification = "inconclusive"
			}
			limitations := f.Limitations
			if limitations == "" {
				limitations = f.Description
			}
			if limitations == "" {
				limitations = "Source observation only; exploitability is not independently established."
			}
			evidence := f.Evidence
			for _, record := range f.EvidenceRecords {
				if record.Operation == "response.session_timeout_outcome" {
					detail, valid := sessionTimeoutReview(record.TimeoutMode, record.TimeoutOutcome, record.TimeoutReason, record.PolicySeconds, record.ElapsedSeconds, record.BaselineStatus, record.HTTPStatus, record.IntermediateStatus, record.IntermediateElapsedSeconds)
					evidence += "; " + detail
					if !valid {
						classification = "inconclusive"
					}
				}
				if record.Operation == "response.policy_outcome_is" {
					switch record.PolicyOutcome {
					case "violation_candidate", "denied", "allowed", "inconclusive":
						evidence += "; source policy outcome: " + record.PolicyOutcome
					}
					if record.ExpectedAccess == "deny" || record.ExpectedAccess == "allow" {
						evidence += "; expected access: " + record.ExpectedAccess
					}
				}
			}
			r.Observations = append(r.Observations, EvidenceEntry{Category: canonicalCategory(f), Endpoint: endpoint, Parameter: f.Parameter, Classification: classification, EvidenceOrigin: origin, SourceFile: fn, SourceFiles: []string{fn}, EvidenceCount: 1, Evidence: evidence, Exploitability: "not_established", Limitations: limitations, Remediation: f.Remediation, Authentication: auth, SecurityLevel: s.SecurityLevel})
		}
		for _, pa := range s.ParameterAssessments {
			category := "Parameter assessment"
			switch pa.Workflow {
			case "fi-canary", "mapped-approved-fi-canary":
				category = "Controlled file inclusion"
			case "generic-path-traversal":
				category = "Controlled path traversal"
			case "generic-sql-get", "generic-sql-post":
				category = "SQL injection"
			case "dvwa-automatic-sql-blind-confirm":
				category = "DVWA bounded blind SQL injection"
			case "mutillidae-automatic-r5-command":
				category = "Mutillidae bounded command injection"
			case "dvwa-automatic-r1-file-inclusion":
				category = "DVWA file selection / inclusion verification"
			case "dvwa-automatic-r7-traversal":
				category = "DVWA controlled directory traversal"
			case "dvwa-automatic-r8-weak-session":
				category = "DVWA auxiliary cookie predictability"
			case "dvwa-r8-authz-nonadmin":
				category = "DVWA cross-role authorization"
			case "php-controlled-command-vulnerable", "php-controlled-command-secure":
				category = "Controlled command injection"
			case "php-controlled-deserialization-vulnerable", "php-controlled-deserialization-secure":
				category = "Controlled PHP deserialization"
			}
			reason := pa.Reason
			if reason == "" {
				reason = "Parameter assessment workflow " + pa.Workflow + ": " + pa.Outcome
			}
			entry := EvidenceEntry{Category: category, Endpoint: pa.URL, Parameter: pa.Parameter, Classification: pa.Outcome, EvidenceOrigin: "automated_vulnora_report", SourceFile: fn, SourceFiles: []string{fn}, EvidenceCount: 1, Evidence: reason, Authentication: auth, Limitations: "Outcome is limited to the configured controls in this source report."}
			if (category == "SQL injection" || category == "Controlled command injection") && (pa.Outcome == "not_observed" || pa.Outcome == "not_demonstrated") && (strings.TrimSpace(pa.Reason) == "" || strings.TrimSpace(pa.URL) == "" || strings.TrimSpace(pa.Parameter) == "") {
				entry.Classification = "inconclusive"
				entry.Evidence = "Missing explicit control diagnostic or endpoint/parameter binding."
				r.Observations = append(r.Observations, entry)
				continue
			}
			if pa.Workflow == "generic-path-traversal" {
				entry = reviewTraversalEvidence(entry, s.Status, pa.Reason)
				if entry.Classification == "not_observed" {
					r.NegativeControls = append(r.NegativeControls, entry)
				} else {
					r.Observations = append(r.Observations, entry)
				}
				continue
			}
			switch pa.Outcome {
			case "not_observed", "not_demonstrated":
				r.NegativeControls = append(r.NegativeControls, entry)
			case "assessed_no_finding":
				if pa.Workflow == "php-controlled-deserialization-secure" &&
					s.Status == "completed" &&
					pa.Parameter == "data" &&
					strings.TrimSpace(pa.URL) != "" &&
					strings.TrimSpace(pa.Reason) != "" {
					entry.Exploitability = "not_established"
					entry.Limitations = "Scoped negative for fixed harmless PHP deserialization controls only; broader safety is not established."
					r.NegativeControls = append(r.NegativeControls, entry)
				} else {
					entry.Classification = "inconclusive"
					entry.Evidence = "Insufficient verified context for a scoped negative control."
					r.Observations = append(r.Observations, entry)
				}
			case "inconclusive", "skipped", "not_assessed":
				r.Observations = append(r.Observations, entry)
			case "observed":
				entry.Exploitability = "not_established"
				r.Observations = append(r.Observations, entry)
			case "file_selection_observed", "controlled_file_inclusion_verified", "controlled_path_traversal_verified", "predictable_demo_cookie_sequence_verified", "nonadmin_admin_only_user_listing_verified", "confirmed_lab_blind_boolean_sqli", "fixed_command_output_verified":
				// Control evidence, not a second confirmed vulnerability.
				// The singular confirmed R1/R7 finding is carried in s.Findings.
				entry.Exploitability = "bounded_controls_only"
				r.Observations = append(r.Observations, entry)
			}
		}
		// Normalized workflow results are a fallback, not duplicate evidence.
		for _, a := range s.AssessmentResults {
			if a.SourceKind != "parameter_assessment" || (a.SourceID != "php-controlled-command-secure" && a.SourceID != "php-controlled-command-vulnerable") {
				continue
			}
			found := false
			for _, pa := range s.ParameterAssessments {
				if pa.Workflow == a.SourceID && pa.URL == a.ResourceURL {
					found = true
					break
				}
			}
			if found {
				continue
			}
			entry := EvidenceEntry{Category: "Controlled command injection", Endpoint: a.ResourceURL, Parameter: "input", Classification: a.Outcome, EvidenceOrigin: "automated_vulnora_report", SourceFile: fn, SourceFiles: []string{fn}, EvidenceCount: 1, Evidence: a.Reason, Authentication: auth, Limitations: "Outcome is limited to the configured controls in this source report."}
			if (a.Outcome == "not_observed" || a.Outcome == "not_demonstrated") && (strings.TrimSpace(a.Reason) == "" || strings.TrimSpace(a.ResourceURL) == "") {
				entry.Classification = "inconclusive"
				entry.Evidence = "Missing explicit command control diagnostic or endpoint binding."
				r.Observations = append(r.Observations, entry)
				continue
			}
			switch a.Outcome {
			case "not_observed", "not_demonstrated":
				r.NegativeControls = append(r.NegativeControls, entry)
			case "inconclusive":
				r.Observations = append(r.Observations, entry)
			}
		}
		hasExplicitCommand := false
		for _, a := range s.AssessmentResults {
			if a.SourceKind == "parameter_assessment" && (a.SourceID == "php-controlled-command-secure" || a.SourceID == "php-controlled-command-vulnerable") {
				hasExplicitCommand = true
			}
		}
		if knownSecureFixture(fn) && len(s.ParameterAssessments) == 0 && !hasExplicitCommand && !hasFixtureVulnerability(s.Findings) {
			r.Observations = append(r.Observations, EvidenceEntry{Category: secureFixtureCategory(fn), Endpoint: secureFixtureEndpoint(s), Classification: "inconclusive", EvidenceOrigin: origin, SourceFile: fn, Evidence: "Legacy fixture report lacks an explicit category-specific control outcome.", Exploitability: "not_established", Limitations: "Absence of a finding does not establish secure behavior.", Authentication: auth})
		}
		// Legacy upload reports do not retain a category-specific negative result.
		// Never infer successful controls from a filename or absent finding.
		if fn == "php-upload-secure.json" && len(s.ParameterAssessments) == 0 && !hasFixtureVulnerability(s.Findings) {
			r.Observations = append(r.Observations, EvidenceEntry{Category: "Secure upload fixture review", Endpoint: s.Target, Classification: "inconclusive", EvidenceOrigin: origin, SourceFile: fn, Evidence: "No confirmed upload finding; explicit upload control outcome not retained in legacy report.", Limitations: "Upload rejection, retrieval denial and policy enforcement are not established.", Authentication: auth})
		}
	}
	r.AdvisoryReview = consolidateAdvisoryReview(r.AdvisoryReview)
	r.Potential = deduplicatePotential(r.Potential)
	if manualPath != "" {
		var m ManualProof
		if err := readJSON(manualPath, &m); err != nil {
			return r, err
		}
		if !m.OperatorVerified || m.Category != "Reflected XSS" || m.Endpoint == "" || m.EvidenceReference == "" || m.BrowserMarker == "" || m.ObservedValue == "" || (m.SecurityLevel != "low" && m.SecurityLevel != "high") {
			return r, errors.New("manual XSS evidence requires category Reflected XSS, endpoint, low/high level, marker, observed value, reference, and operator_verified=true")
		}
		cl := "manual_browser_execution_observed"
		if m.ObservedValue != m.BrowserMarker {
			cl = "manual_browser_execution_not_demonstrated"
		}
		r.ManualEvidence = append(r.ManualEvidence, EvidenceEntry{Category: m.Category, Endpoint: m.Endpoint, Classification: cl, EvidenceOrigin: "operator_manual_not_automated", SourceFile: filepath.Base(manualPath), Evidence: "Operator-reported marker comparison; evidence reference: " + filepath.Base(m.EvidenceReference), SecurityLevel: m.SecurityLevel, Limitations: "Self-attested browser observation; screenshot and authenticated security level require independent review."})
	}
	sort.Slice(r.Sources, func(i, j int) bool { return r.Sources[i].File < r.Sources[j].File })
	r.Summary = map[string]int{"sources": len(r.Sources), "confirmed_findings": len(r.Confirmed), "potential_findings": len(r.Potential), "observations": len(r.Observations), "negative_controls": len(r.NegativeControls), "manual_evidence": len(r.ManualEvidence)}
	annotateEvidenceTaxonomy(r.Confirmed)
	annotateEvidenceTaxonomy(r.Potential)
	annotateEvidenceTaxonomy(r.Observations)
	annotateEvidenceTaxonomy(r.NegativeControls)
	annotateEvidenceTaxonomy(r.ManualEvidence)
	r.AssessmentMatrix = r.Matrix()
	if r.AdvisoryReview == nil {
		r.AdvisoryReview = []AdvisoryReviewRow{}
	}
	r.Integrity = r.IntegrityReview()
	r.Submission = r.SubmissionSummary()
	return r, nil
}

// Only source-recorded effects are described. These are not inferred exploit chains.
func explicitBoundedEffect(f finding) string {
	switch f.VulnerabilityID {
	case "php.file_path_control":
		return "Controlled canary file inclusion (source-described); unrestricted access not established"
	case "php.controlled_command_injection":
		return "Fixed harmless shell separator marker (source-described); arbitrary execution not established"
	case "php.loose_comparison_bypass":
		return "Mismatched numeric-string token accepted by fixture (source-described); no real account bypass"
	case "php.unsafe_object_deserialization":
		return "Harmless PHP __wakeup marker invoked (source-described); no gadget chain demonstrated"
	case "php.public_upload_retrieval":
		return "Harmless text upload and retrieval (source-described); executable upload and arbitrary code execution not established"
	default:
		return ""
	}
}
func knownSecureFixture(name string) bool {
	return name == "command-secure-v086.json" || name == "loose-secure-v086.json" || name == "deser-secure-v086.json"
}
func secureFixtureCategory(name string) string {
	switch name {
	case "command-secure-v086.json":
		return "Controlled command injection"
	case "loose-secure-v086.json":
		return "PHP loose comparison bypass"
	case "deser-secure-v086.json":
		return "PHP object deserialization"
	}
	return "Fixture assessment"
}
func secureFixtureEndpoint(s sourceReport) string {
	for _, x := range s.AssessmentResults {
		if strings.Contains(x.ResourceURL, "-secure.php") {
			return x.ResourceURL
		}
	}
	return s.Target
}
func hasFixtureVulnerability(fs []finding) bool {
	for _, f := range fs {
		if isConfirmed(f.Status) {
			return true
		}
	}
	return false
}
func normalizedEndpoint(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	// Do not store secret-bearing query values as identity; preserve route and query parameter names.
	keys := []string{}
	for k := range u.Query() {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	u.RawQuery = strings.Join(keys, "&")
	u.Fragment = ""
	return u.String()
}
func deduplicatePotential(entries []EvidenceEntry) []EvidenceEntry {
	index := map[string]int{}
	out := []EvidenceEntry{}
	for _, e := range entries {
		key := normalizedEndpoint(e.Endpoint) + "\x00" + strings.ToLower(e.Category) + "\x00" + e.Parameter + "\x00" + e.SecurityLevel
		if i, ok := index[key]; ok {
			out[i].SourceFiles = append(out[i].SourceFiles, e.SourceFile)
			out[i].EvidenceCount++
			continue
		}
		index[key] = len(out)
		out = append(out, e)
	}
	return out
}
