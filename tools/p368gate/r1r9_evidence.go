package main

import (
	"fmt"
	"net/url"
	"strings"
)

// recordedFinding contains classification metadata only; HTTP response bodies,
// credentials and payloads are never consumed by the release evidence gate.
type recordedFinding struct {
	RuleID               string   `json:"rule_id"`
	VulnerabilityID      string   `json:"vulnerability_id"`
	Status               string   `json:"status"`
	URL                  string   `json:"url"`
	DetectedBy           []string `json:"detected_by"`
	ExploitabilityStatus string   `json:"exploitability_status"`
}

type recordedR6Lab struct {
	Status              string `json:"status"`
	Scope               string `json:"scope"`
	Exploitability      string `json:"exploitability"`
	Requests            int    `json:"requests"`
	RepeatCount         int    `json:"repeat_count"`
	SourceAttested      bool   `json:"source_attested"`
	InvalidInputBlocked bool   `json:"invalid_input_blocked"`
	VulnerableBehavior  string `json:"vulnerable_behavior"`
	SecureBehavior      string `json:"secure_behavior"`
}

type recordedR7Lab struct {
	Status                  string `json:"status"`
	Scope                   string `json:"scope"`
	Exploitability          string `json:"exploitability"`
	Requests                int    `json:"requests"`
	RepeatCount             int    `json:"repeat_count"`
	SourceAttested          bool   `json:"source_attested"`
	InsideRootDistinct      bool   `json:"inside_root_distinct"`
	OutsideRootReadVerified bool   `json:"outside_root_read_verified"`
	SecureControlBlocked    bool   `json:"secure_control_blocked"`
	MissingControlBlocked   bool   `json:"missing_control_blocked"`
}

type extendedScan struct {
	Target         string            `json:"target"`
	Status         string            `json:"status"`
	Findings       []recordedFinding `json:"findings"`
	Assessments    []assessment      `json:"parameter_assessments"`
	R6SQLLab       *recordedR6Lab    `json:"r6_sql_lab"`
	R7TraversalLab *recordedR7Lab    `json:"r7_traversal_lab"`
}

func sameResource(a, b string) bool {
	left, e1 := url.Parse(a)
	right, e2 := url.Parse(b)
	return e1 == nil && e2 == nil && left.Scheme == right.Scheme &&
		strings.EqualFold(left.Host, right.Host) && left.EscapedPath() == right.EscapedPath()
}

func confirmedFinding(findings []recordedFinding, ruleID, address string) bool {
	for _, f := range findings {
		if f.Status != "confirmed" || !sameResource(f.URL, address) {
			continue
		}
		if f.RuleID == ruleID {
			return true
		}
		for _, detector := range f.DetectedBy {
			if detector == ruleID {
				return true
			}
		}
	}
	return false
}

func addExtendedEvidence(r *report, path, digest, target, address, area, workflow, outcome, category, notes string, seen map[string]bool) {
	key := strings.Join([]string{area, digest, workflow, outcome, address, category}, "|")
	if seen[key] {
		return
	}
	seen[key] = true
	r.Evidence = append(r.Evidence, evidence{
		Area: area, Source: path, SHA256: digest, Target: target,
		Workflow: workflow, Outcome: outcome, Category: category, Notes: notes,
	})
}

// ingestExtended adds evidence missing from the historical subset mapping.
// Only the source report's own completed/zero-error scan is accepted by ingest;
// this function does not perform HTTP requests or infer independent approval.
func ingestExtended(r *report, path, digest string, seen map[string]bool) error {
	var s extendedScan
	secondHash, err := load(path, &s)
	if err != nil {
		return err
	}
	if secondHash != digest {
		return fmt.Errorf("%s: source changed during reconciliation", path)
	}

	add := func(a assessment, area, category, notes string) {
		addExtendedEvidence(r, path, digest, s.Target, a.URL, area, a.Workflow, a.Outcome, category, notes, seen)
	}
	for _, a := range s.Assessments {
		switch a.Workflow {
		case "fi-canary":
			switch a.Outcome {
			case "confirmed":
				if confirmedFinding(s.Findings, a.Workflow, a.URL) {
					add(a, "R1", "bounded_canary_file_read", "scanner-reported canary read in authorized fixture; not arbitrary file access")
				}
			case "not_observed":
				add(a, "R1", "file_read_control_not_observed", "negative for this exact input only; not proof of general absence")
			}
		case "generic-path-traversal":
			switch a.Outcome {
			case "observed":
				add(a, "R7", "traversal_indicator_observed", "workflow-reported input-dependent path behavior; document-root escape not established")
			case "not_observed":
				add(a, "R7", "traversal_indicator_not_observed", "negative observation scoped to this input and workflow")
			}
		case "r2-cgi-prerequisite", "r2-session-upload-progress":
			if a.Outcome == "controls_observed" || a.Outcome == "prerequisite_verified" || a.Outcome == "not_observed" {
				add(a, "R2", "bounded_runtime_prerequisite_control", "runtime or CGI precondition check only; no native memory exploitability inferred")
			}
		case "r3-generic-upload-policy-bounded":
			// The historical mapper already covers policy_controls_observed and
			// retrieval_observed. Retain the combined verified secure control.
			if a.Outcome == "retrieval_and_php_extension_denied" || a.Outcome == "php_extension_denied" {
				add(a, "R3", "inert_upload_policy_control", "bounded approved inert upload / executable-extension denial; no code execution established")
			}
		case "r3-mutillidae-upload-bounded":
			if a.Outcome == "policy_controls_observed" {
				add(a, "R3", "mutillidae_inert_upload_policy", "approved Mutillidae inert upload policy controls; no executable upload verified")
			}
		case "php-controlled-deserialization-vulnerable":
			if a.Outcome == "confirmed" && confirmedFinding(s.Findings, a.Workflow, a.URL) {
				add(a, "R4", "bounded_php_object_wakeup", "fixed benign PHP __wakeup marker verified in owned lab; gadget-chain exploitation not established")
			} else if a.Outcome == "not_observed" {
				add(a, "R4", "deserialization_control_not_observed", "negative fixed-input deserialization observation only")
			}
		case "php-controlled-command-vulnerable":
			if a.Outcome == "confirmed" && confirmedFinding(s.Findings, a.Workflow, a.URL) {
				add(a, "R5", "bounded_command_interpretation", "fixed inert command marker in owned lab; unrestricted system command execution not demonstrated")
			}
		case "php-controlled-command-secure":
			if a.Outcome == "not_observed" {
				add(a, "R5", "secure_command_control_not_observed", "negative fixed-input command control in owned lab")
			}
		case "r8-controlled-authorization":
			if a.Outcome == "bounded_cross_owner_access_verified" && confirmedFinding(s.Findings, a.Workflow, a.URL) {
				add(a, "R8", "bounded_cross_owner_authorization_violation", "owned fixture demonstrated cross-owner dummy-record access with secure negative control; not a real-site IDOR claim")
			}
		case "r8-controlled-session-lifecycle":
			if a.Outcome == "controls_observed" {
				add(a, "R8", "bounded_session_lifecycle_controls", "fixture session rotation and replay controls; no session vulnerability established")
			}
		case "phpinfo-workflow":
			if a.Outcome == "public_exposure_confirmed" && confirmedFinding(s.Findings, a.Workflow, a.URL) {
				add(a, "R9", "anonymous_phpinfo_disclosure", "anonymous GET verified public PHP configuration information disclosure; no code execution established")
			} else if a.Outcome == "not_observed" {
				add(a, "R9", "anonymous_phpinfo_not_observed", "anonymous PHPinfo exposure not observed for this exact path; authenticated visibility may differ")
			}
		}
	}

	// The native proofs are separate top-level fields, not parameter assessments.
	// Require the exact source-attested loopback contracts to prevent treating a
	// version indicator, partial run or arbitrary JSON claim as a bounded proof.
	if p := s.R6SQLLab; p != nil && s.Target == "http://127.0.0.1:18138/" &&
		p.Status == "confirmed_bounded_sql_query_effect" &&
		p.Scope == "owned_loopback_sqlite_fixture" && p.Exploitability == "bounded_effect_verified" &&
		p.SourceAttested && p.InvalidInputBlocked && p.RepeatCount == 2 && p.Requests == 15 &&
		p.VulnerableBehavior == "baseline_and_true_row_false_no_row_repeated" &&
		p.SecureBehavior == "baseline_row_true_and_false_no_row_repeated" {
		addExtendedEvidence(r, path, digest, s.Target, s.Target, "R6", "r6-sql-lab", p.Status, "source_attested_sqlite_fixture_proof", "exact owned loopback SQLite fixture; repeated true/false, prepared-statement and invalid-input controls; no general SQL injection claim", seen)
	}
	if p := s.R7TraversalLab; p != nil && s.Target == "http://127.0.0.1:18141/" &&
		p.Status == "confirmed_bounded_directory_escape" &&
		p.Scope == "owned_loopback_php_directory_escape_fixture" && p.Exploitability == "bounded_effect_verified" &&
		p.SourceAttested && p.InsideRootDistinct && p.OutsideRootReadVerified &&
		p.SecureControlBlocked && p.MissingControlBlocked && p.RepeatCount == 2 && p.Requests == 15 {
		addExtendedEvidence(r, path, digest, s.Target, s.Target, "R7", "r7-traversal-lab", p.Status, "source_attested_outside_root_fixture_proof", "exact owned loopback fixture; repeated outside-root canary read with secure and missing-file controls; no arbitrary target file access claim", seen)
	}
	return nil
}
