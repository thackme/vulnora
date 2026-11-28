package scanner

import (
	"github.com/YOUR_USERNAME/php-assessment/internal/workflow"
	"strings"
)

// WorkflowOutcome is a one-row-per-installed-definition accounting ledger.
// It must not be interpreted as a vulnerability or exploitability verdict.
// A workflow can be evaluated without a request, and 'potential' is not proof.
type WorkflowOutcome struct {
	ID                   string `json:"id"`
	Outcome              string `json:"outcome"`
	Reason               string `json:"reason,omitempty"`
	Findings             int    `json:"findings"`
	ConfirmedFindings    int    `json:"confirmed_findings"`
	PotentialFindings    int    `json:"potential_findings"`
	OtherFindings        int    `json:"other_findings"`
	Observations         int    `json:"observations"`
	ChainAssessments     int    `json:"chain_assessments"`
	ParameterAssessments int    `json:"parameter_assessments"`
	// ParameterOutcomes preserves per-input outcomes rather than flattening mixed
	// inconclusive, skipped, and negative controls into a single workflow label.
	ParameterOutcomes map[string]int `json:"parameter_outcomes,omitempty"`
	ExecutionErrors   int            `json:"execution_errors,omitempty"`
}

func reconcileWorkflowOutcomes(defs []workflow.Definition, report Report) []WorkflowOutcome {
	outcomes := make([]WorkflowOutcome, 0, len(defs))
	for _, def := range defs {
		row := WorkflowOutcome{ID: def.ID, Outcome: "evaluated_no_finding", Reason: "no positive finding from workflow; not evidence of absence"}
		// A workflow can have some completed input checks before a budget or
		// applicability skip. Do not discard those results when reconciling.
		skipReason := ""
		for _, skipped := range report.SkippedWorkflows {
			if skipped.ID == def.ID {
				skipReason = skipped.Reason
				break
			}
		}
		inconclusive := false
		for _, a := range report.ParameterAssessments {
			if a.Workflow != def.ID {
				continue
			}
			row.ParameterAssessments++
			if row.ParameterOutcomes == nil {
				row.ParameterOutcomes = make(map[string]int)
			}
			row.ParameterOutcomes[a.Outcome]++
			if a.Outcome == "inconclusive" {
				inconclusive = true
			}
		}
		for _, f := range report.Findings {
			// PHPinfo findings may merge into a crawler-owned primary finding.
			// Count this detector only if its own anonymous check verified
			// the same endpoint and consolidation retained detector provenance.
			attributed := f.RuleID == def.ID
			if def.ID == "phpinfo-workflow" {
				verifiedURL := false
				for _, a := range report.ParameterAssessments {
					if a.Workflow == def.ID && a.Outcome == "public_exposure_confirmed" && a.URL == f.URL {
						verifiedURL = true
						break
					}
				}
				if !verifiedURL {
					continue
				}
				if !attributed {
					for _, detector := range f.DetectedBy {
						if detector == def.ID {
							attributed = true
							break
						}
					}
				}
			}
			if attributed {
				row.Findings++
				switch f.Status {
				case "confirmed":
					row.ConfirmedFindings++
				case "potential":
					row.PotentialFindings++
				default:
					row.OtherFindings++
				}
			}
		}
		for _, f := range report.Observations {
			if f.RuleID == def.ID {
				row.Observations++
			}
		}
		for _, f := range report.ChainAssessments {
			if f.RuleID == def.ID {
				row.ChainAssessments++
			}
		}
		failed := false
		for _, message := range report.Errors {
			if strings.HasPrefix(message, "workflow "+def.ID+":") {
				failed = true
				row.ExecutionErrors++
			}
		}
		// All inputs skipped is not equivalent to an assessed negative.
		assessedInputs := row.ParameterAssessments - row.ParameterOutcomes["skipped"] - row.ParameterOutcomes["not_assessed"]
		hasResult := row.Findings > 0 || row.Observations > 0 || row.ChainAssessments > 0
		switch {
		case failed:
			row.Outcome = "inconclusive"
			row.Reason = "workflow execution reported an error; see scan errors"
		case def.ForEach == "form_surface" && len(def.Steps) == 1 && def.Steps[0].Use == "verify.generic_upload_policy_controls" && row.ParameterOutcomes["retrieval_observed"]+row.ParameterOutcomes["retrieval_and_php_extension_denied"] > 0:
			if row.ParameterOutcomes["retrieval_and_php_extension_denied"] > 0 {
				row.Outcome = "retrieval_and_php_extension_denied"
			} else {
				row.Outcome = "retrieval_observed"
			}
			row.Reason = "controlled inert upload retrievable; no executable upload or server-side execution demonstrated"
		case hasResult:
			row.Outcome = "result_observed"
			row.Reason = "workflow evidence recorded; confirmed, potential, observation and chain counts are separate; no automatic exploitability claim"
		case inconclusive:
			row.Outcome = "inconclusive"
			row.Reason = "at least one parameter assessment inconclusive"
		case assessedInputs == 0:
			row.Outcome = "not_assessed"
			row.Reason = "no verified workflow assessment executed"
		case def.ForEach == "form_surface" && len(def.Steps) == 1 && def.Steps[0].Use == "verify.generic_upload_policy_controls":
			// An active upload control is not a passive form-surface observation.
			// Preserve exact bounded control results without claiming exploitability.
			for _, outcome := range []string{"retrieval_and_php_extension_denied", "php_extension_denied", "retrieval_observed", "retrieval_not_observed", "policy_controls_observed"} {
				if row.ParameterOutcomes[outcome] > 0 {
					row.Outcome = outcome
					row.Reason = "bounded inert upload control evidence recorded; file execution and exploitability not established"
					break
				}
			}
			if row.Outcome == "evaluated_no_finding" && row.ParameterOutcomes["inconclusive"] > 0 {
				row.Outcome = "inconclusive"
				row.Reason = "upload policy controls inconclusive"
			}
		case def.ForEach == "form_surface" || def.ForEach == "session_evidence":
			row.Outcome = "applicability_observed"
			if def.ForEach == "session_evidence" {
				row.Reason = "verified cookie-dependent protected-resource access; no authentication vulnerability demonstrated"
			} else {
				row.Reason = "read-only form surface identified; no vulnerability or exploitability assessment performed"
			}
		case len(def.Steps) == 1 && def.Steps[0].Use == "verify.mutillidae_upload_bounded":
			row.Outcome = "applicability_observed"
			row.Reason = "bounded inert upload policy controls recorded; refer to parameter assessment; no vulnerability confirmed"
		default:
			row.Outcome = "assessed_no_finding"
			row.Reason = "workflow-specific parameter assessments recorded without a positive finding; independent scanner findings may differ"
		}
		if skipReason != "" {
			if row.Outcome == "not_assessed" {
				row.Reason = skipReason
			} else {
				// Partial coverage must remain visible even if some results exist.
				row.Reason += "; additional workflow coverage skipped: " + skipReason
			}
		}
		if row.Outcome == "assessed_no_finding" && row.ParameterOutcomes["skipped"] > 0 {
			row.Outcome = "inconclusive"
			row.Reason = "some inputs assessed without a finding, but other inputs skipped; no complete negative conclusion"
		}

		outcomes = append(outcomes, row)
	}
	return outcomes
}
