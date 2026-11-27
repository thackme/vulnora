package scanner

import "strings"

// AssessmentResult is a normalized, additive interpretation of an existing
// finding, diagnostic observation, or skipped workflow. It never grants
// capabilities and never upgrades the underlying finding's verification status.
type AssessmentResult struct {
	SourceKind          string   `json:"source_kind"`
	SourceID            string   `json:"source_id"`
	ResourceURL         string   `json:"resource_url,omitempty"`
	Outcome             string   `json:"outcome"`
	Reason              string   `json:"reason,omitempty"`
	VerificationScope   string   `json:"verification_scope,omitempty"`
	EvidenceOperations  []string `json:"evidence_operations,omitempty"`
	VerificationSources []string `json:"verification_sources,omitempty"`
}

func normalizeAssessmentResults(r Report) []AssessmentResult {
	out := make([]AssessmentResult, 0, len(r.Findings)+len(r.Observations)+len(r.SkippedWorkflows)+len(r.ChainAssessments))
	appendResult := func(f Finding, kind string) {
		a := AssessmentResult{SourceKind: kind, SourceID: f.RuleID, ResourceURL: f.URL}
		if kind == "vulnerability" {
			a.VerificationSources = uniqueStrings(f.DetectedBy)
		}
		for _, e := range f.EvidenceRecords {
			if e.Operation != "" {
				a.EvidenceOperations = append(a.EvidenceOperations, e.Operation)
			}
		}
		a.EvidenceOperations = uniqueStrings(a.EvidenceOperations)
		if kind == "observation" {
			a.Outcome = "observed"
			for _, e := range f.EvidenceRecords {
				if e.TimeoutOutcome != "" {
					a.Outcome = e.TimeoutOutcome
					a.Reason = e.TimeoutReason
					a.VerificationScope = "configured_session_policy"
				} else if e.PolicyOutcome != "" && a.VerificationScope == "" {
					a.Outcome = e.PolicyOutcome
					a.VerificationScope = "configured_authorization_policy"
				}
			}
		} else {
			switch f.Status {
			case "confirmed":
				if f.Verification != nil && f.Verification.Scope != "" {
					a.Outcome = "verified_configured_condition"
					a.VerificationScope = f.Verification.Scope
					if !f.Verification.ProductionIdentityVerified {
						a.Reason = "production_identity_unverified"
					}
				} else {
					a.Outcome = "confirmed"
					a.VerificationScope = "workflow_evidence"
				}
			case "potential":
				a.Outcome = "potential"
			default:
				a.Outcome = "inconclusive"
				a.Reason = "unrecognized_finding_status"
			}
		}
		out = append(out, a)
	}
	for _, f := range r.Findings {
		appendResult(f, "vulnerability")
	}
	for _, f := range r.Observations {
		appendResult(f, "observation")
	}
	for _, p := range r.ParameterAssessments {
		out = append(out, AssessmentResult{SourceKind: "parameter_assessment", SourceID: p.Workflow, ResourceURL: p.URL, Outcome: p.Outcome, Reason: p.Reason, VerificationScope: "configured_parameter_controls"})
	}
	// Chains remain independent assessments, never additional vulnerabilities.
	for _, chain := range r.ChainAssessments {
		a := AssessmentResult{SourceKind: "chain", SourceID: chain.RuleID, ResourceURL: chain.URL, Outcome: chain.Status, Reason: chain.Evidence, VerificationScope: "controlled_data_dependency"}
		for _, e := range chain.EvidenceRecords {
			if e.Operation != "" {
				a.EvidenceOperations = append(a.EvidenceOperations, e.Operation)
			}
		}
		a.EvidenceOperations = uniqueStrings(a.EvidenceOperations)
		out = append(out, a)
	}
	for _, s := range r.SkippedWorkflows {
		a := AssessmentResult{SourceKind: "workflow", SourceID: s.ID, Outcome: "not_assessed", Reason: s.Reason}
		// Skip reasons originate from the engine, but guard against accidentally
		// exporting sensitive values from future workflow extensions.
		if strings.ContainsAny(a.Reason, "\r\n") {
			a.Reason = "workflow_skipped"
		}
		out = append(out, a)
	}
	return out
}
