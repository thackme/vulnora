package profile

import (
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/YOUR_USERNAME/php-assessment/internal/scanner"
)

// ExecutionTrace reconciles an immutable preparation plan against a later
// scan report. The reconciliation is offline and does not perform HTTP I/O.
type ExecutionTrace struct {
	ProfileID  string                `json:"profile_id"`
	Target     string                `json:"target"`
	ScanStatus string                `json:"scan_status"`
	Entries    []ExecutionTraceEntry `json:"entries"`
	Summary    ExecutionTraceSummary `json:"summary"`
	Note       string                `json:"note"`
}
type ExecutionTraceEntry struct {
	WorkflowID      string `json:"workflow_id"`
	PlannedDecision string `json:"planned_decision"`
	Endpoint        string `json:"endpoint,omitempty"`
	Parameter       string `json:"parameter,omitempty"`
	Execution       string `json:"execution"`
	Outcome         string `json:"outcome"`
	Reason          string `json:"reason"`
}
type ExecutionTraceSummary struct {
	Total         int `json:"total"`
	Confirmed     int `json:"confirmed"`
	Observed      int `json:"observed"`
	Inconclusive  int `json:"inconclusive"`
	NoMatch       int `json:"no_match"`
	NotAssessed   int `json:"not_assessed"`
	PlanDeviation int `json:"plan_deviation"`
	Other         int `json:"other"`
}

func canonicalURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	u.Fragment = ""
	u.RawQuery = ""
	u.RawPath = ""
	u.Host = strings.ToLower(u.Host)
	return u.String()
}

// ReconcileAssessmentPlan rejects unrelated targets and profiles before any
// outcome comparison. Findings must be matched to the configured input, not
// merely a finding from the same workflow on another endpoint.
func ReconcileAssessmentPlan(plan AssessmentPlan, report scanner.Report) (ExecutionTrace, error) {
	trace := ExecutionTrace{ProfileID: plan.ProfileID, Target: plan.Target, ScanStatus: report.Status, Note: "Traceability is retrospective. Preflight eligibility is not vulnerability proof; no_match does not establish security. No requests were sent by reconciliation."}
	if plan.ProfileID == "" || report.Profile == nil || plan.ProfileID != report.Profile.ID {
		return trace, fmt.Errorf("assessment plan and scan report must have the same nonempty profile ID")
	}
	if canonicalURL(plan.Target) == "" || canonicalURL(report.Target) == "" || canonicalURL(plan.Target) != canonicalURL(report.Target) {
		return trace, fmt.Errorf("assessment plan and scan report target mismatch")
	}
	if len(plan.Entries) == 0 {
		return trace, fmt.Errorf("assessment plan has no entries")
	}
	coverage := map[string]scanner.CoverageEntry{}
	for _, c := range report.Profile.Coverage {
		if _, exists := coverage[c.WorkflowID]; exists {
			return trace, fmt.Errorf("duplicate report workflow %q", c.WorkflowID)
		}
		coverage[c.WorkflowID] = c
	}
	tested := map[string][]scanner.ParameterCoverageEntry{}
	for _, p := range report.Profile.ParameterCoverage {
		tested[p.WorkflowID] = append(tested[p.WorkflowID], p)
	}
	seen := map[string]bool{}
	for _, e := range plan.Entries {
		if e.WorkflowID == "" || seen[e.WorkflowID] {
			return trace, fmt.Errorf("empty or duplicate planned workflow ID %q", e.WorkflowID)
		}
		seen[e.WorkflowID] = true
		entry := ExecutionTraceEntry{WorkflowID: e.WorkflowID, PlannedDecision: e.Decision, Endpoint: e.Endpoint, Parameter: e.Parameter, Execution: "not_assessed", Outcome: "not_assessed", Reason: "no matching executed parameter assessment in report"}
		c, exists := coverage[e.WorkflowID]
		if !exists {
			entry.Reason = "workflow is absent from scan profile coverage"
		} else {
			// Explicit input-binding evidence takes precedence over aggregate coverage.
			for _, item := range tested[e.WorkflowID] {
				if e.Parameter != "" && item.Parameter != e.Parameter {
					continue
				}
				if e.Endpoint != "" && canonicalURL(e.Endpoint) != canonicalURL(item.URL) {
					continue
				}
				entry.Execution = "assessed"
				entry.Outcome = item.Outcome
				entry.Reason = item.Reason
				if entry.Reason == "" {
					entry.Reason = "matching parameter assessment recorded"
				}
				break
			}
			// For legacy profiles without a configured endpoint or input, the
			// workflow coverage can be used only if the workflow actually produced
			// evidence or a recorded non-assessment state.
			if entry.Execution == "not_assessed" && e.Endpoint == "" && e.Parameter == "" {
				switch c.Outcome {
				case "confirmed", "verified", "observed", "potential", "inconclusive", "no_match":
					entry.Execution = "assessed"
					entry.Outcome = c.Outcome
					entry.Reason = "workflow-level coverage only; input not specified in plan"
				case "not_applicable", "not_assessed":
					entry.Reason = c.Reason
				}
			}
			if entry.Execution == "not_assessed" && c.Outcome == "inconclusive" {
				entry.Outcome = "inconclusive"
				entry.Reason = "workflow inconclusive; no matching parameter evidence"
			}
		}
		// Non-eligible planning decisions never authorize scans. Running one
		// does not retroactively change the planning decision: flag deviation.
		if entry.Execution == "assessed" && e.Decision != "eligible_for_controlled_verification" && e.Decision != "not_preflighted" {
			entry.Execution = "assessed_with_plan_deviation"
			trace.Summary.PlanDeviation++
			entry.Reason += "; scan proceeded despite planning decision: " + e.Decision
		}
		trace.Entries = append(trace.Entries, entry)
		trace.Summary.Total++
		switch entry.Outcome {
		case "confirmed", "verified":
			trace.Summary.Confirmed++
		case "observed", "potential":
			trace.Summary.Observed++
		case "inconclusive":
			trace.Summary.Inconclusive++
		case "no_match", "not_observed":
			trace.Summary.NoMatch++
		case "not_assessed", "not_applicable", "skipped":
			trace.Summary.NotAssessed++
		default:
			trace.Summary.Other++
		}
	}
	// Reject scans containing profile checks absent from the plan; this helps
	// prevent accidentally joining unrelated versions of an assessment.
	for id := range coverage {
		if !seen[id] {
			return trace, fmt.Errorf("scan workflow %q missing from assessment plan", id)
		}
	}
	sort.Slice(trace.Entries, func(i, j int) bool { return trace.Entries[i].WorkflowID < trace.Entries[j].WorkflowID })
	return trace, nil
}
