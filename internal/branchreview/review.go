// Package branchreview reconciles bounded workflow results into offline,
// non-executable conditional decisions. It does not assess vulnerabilities.
package branchreview

import (
	"fmt"
	"strings"

	"github.com/YOUR_USERNAME/php-assessment/internal/inputinventory"
)

type Decision struct {
	ID        string `json:"id"`
	Operation string `json:"operation"`
	FormID    string `json:"form_id"`
	Branch    string `json:"branch"`
	Reason    string `json:"reason"`
	DependsOn string `json:"depends_on,omitempty"`
}
type Report struct {
	Version   string     `json:"version"`
	Mode      string     `json:"mode"`
	Target    string     `json:"target"`
	Status    string     `json:"status"`
	Decisions []Decision `json:"decisions"`
	Note      string     `json:"note"`
}

// Evaluate checks an already-reviewed plan against actual execution evidence.
// No network calls occur and the output cannot authorize new probes.
func Evaluate(plan inputinventory.ReviewedWorkflow, result inputinventory.WorkflowExecution) (Report, error) {
	if plan.Version != 1 || len(plan.Steps) == 0 || len(plan.Steps) > 8 || strings.TrimSpace(plan.Target) == "" || plan.Target != result.Target || result.Mode != "reviewed_bounded_workflow" {
		return Report{}, fmt.Errorf("exact target and existing reviewed workflow results required")
	}
	if result.AssessmentRequests < 0 || result.NetworkRequests < 0 || result.AssessmentRequests > plan.MaxAssessmentRequests || (plan.MaxNetworkRequests > 0 && result.NetworkRequests > plan.MaxNetworkRequests) {
		return Report{}, fmt.Errorf("execution count exceeds authorized plan")
	}
	if len(result.Steps) > len(plan.Steps) {
		return Report{}, fmt.Errorf("extra execution steps not present in plan")
	}
	executed := map[string]inputinventory.WorkflowStepResult{}
	for i, entry := range result.Steps {
		p := plan.Steps[i]
		if entry.ID != p.ID || entry.Operation != p.Operation || entry.ID == "" {
			return Report{}, fmt.Errorf("execution differs from reviewed plan at step %d", i)
		}
		if entry.Assessment == nil || entry.Assessment.FormID != p.FormID || entry.Assessment.Target != plan.Target || entry.Assessment.Operation != p.Operation || entry.AssessmentRequests < 0 || entry.NetworkRequests < 0 {
			return Report{}, fmt.Errorf("missing or mismatched assessment binding at step %d", i)
		}
		if _, exists := executed[entry.ID]; exists {
			return Report{}, fmt.Errorf("duplicate executed step")
		}
		executed[entry.ID] = entry
	}
	report := Report{Version: "0.99.37", Mode: "offline_evidence_branch_review", Target: plan.Target, Status: "review_only", Decisions: []Decision{}, Note: "Retrospective branch decisions from bounded evidence. No network traffic, no authorization, no confirmed vulnerability or general exploit chaining."}
	seen := map[string]bool{}
	for i, p := range plan.Steps {
		if p.ID == "" || seen[p.ID] || p.FormID == "" || (p.Operation != "response.compare" && p.Operation != "response.header_observe") {
			return Report{}, fmt.Errorf("invalid reviewed step %d", i)
		}
		seen[p.ID] = true
		d := Decision{ID: p.ID, FormID: p.FormID, Operation: p.Operation, DependsOn: p.DependsOn, Branch: "manual_review", Reason: "No verified prerequisite"}
		if p.DependsOn != "" {
			parent, ok := executed[p.DependsOn]
			parentPlanFound := false
			for j := 0; j < i; j++ {
				if plan.Steps[j].ID == p.DependsOn && plan.Steps[j].FormID == p.FormID {
					parentPlanFound = true
				}
			}
			if !parentPlanFound {
				return Report{}, fmt.Errorf("dependency %s must refer to earlier step with identical form binding", p.DependsOn)
			}
			if !ok || parent.Decision != "comparison_observed" || parent.Operation != "response.compare" {
				d.Branch = "skip_dependency"
				d.Reason = "Earlier same-form comparison was not observed"
				report.Decisions = append(report.Decisions, d)
				continue
			}
		}
		if entry, ok := executed[p.ID]; ok {
			switch {
			case entry.Decision == "comparison_observed" && p.Operation == "response.compare" && entry.Assessment.Verification.Outcome == "behavior_observed":
				d.Branch = "observation_supported"
				d.Reason = "Repeatable comparison evidence recorded; not proof of a vulnerability"
			case entry.Decision == "header_observed" && p.Operation == "response.header_observe" && entry.Assessment.Verification.Outcome == "behavior_observed":
				d.Branch = "observation_supported"
				d.Reason = "Header evidence recorded; missing headers alone do not establish exploitability"
			default:
				d.Branch = "inconclusive"
				d.Reason = "Operation did not produce a verified matching observation"
			}
		} else {
			d.Branch = "not_executed"
			d.Reason = "Step has no executed evidence; no new network request will be issued"
		}
		report.Decisions = append(report.Decisions, d)
	}
	return report, nil
}
