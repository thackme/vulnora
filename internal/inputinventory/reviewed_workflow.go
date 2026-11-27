package inputinventory

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// ReviewedWorkflow is a bounded JSON execution plan, not an authorization.
// Its template paths are resolved by the CLI before dispatch.
type ReviewedWorkflow struct {
	Version               int                    `json:"version"`
	Target                string                 `json:"target"`
	MaxAssessmentRequests int                    `json:"max_assessment_requests"`
	MaxNetworkRequests    int                    `json:"max_network_requests,omitempty"`
	Steps                 []ReviewedWorkflowStep `json:"steps"`
}
type ReviewedWorkflowStep struct {
	ID        string         `json:"id"`
	DependsOn string         `json:"depends_on,omitempty"`
	When      string         `json:"when,omitempty"` // observed or not_observed; conditional mode only
	Templates string         `json:"templates"`
	FormID    string         `json:"form_id"`
	Operation string         `json:"operation"`
	Baseline  string         `json:"baseline"`
	Changed   string         `json:"changed,omitempty"`
	Bundle    TemplateBundle `json:"-"`
}
type WorkflowStepResult struct {
	ID                 string         `json:"id"`
	DependsOn          string         `json:"depends_on,omitempty"`
	Operation          string         `json:"operation"`
	Decision           string         `json:"decision"`
	Reason             string         `json:"reason,omitempty"`
	AssessmentRequests int            `json:"assessment_requests"`
	NetworkRequests    int            `json:"network_requests"`
	Assessment         *GETAssessment `json:"assessment,omitempty"`
}
type WorkflowExecution struct {
	Target                    string                `json:"target"`
	Mode                      string                `json:"mode"`
	Decision                  string                `json:"decision"`
	MaxAssessmentRequests     int                   `json:"max_assessment_requests"`
	AssessmentRequests        int                   `json:"assessment_requests"`
	MaxNetworkRequests        int                   `json:"max_network_requests"`
	NetworkRequests           int                   `json:"network_requests"`
	RuntimeValidationRequests int                   `json:"runtime_validation_requests"`
	AssessmentRequestAttempts int                   `json:"assessment_request_attempts"`
	SkippedSteps              []string              `json:"skipped_steps,omitempty"`
	Steps                     []WorkflowStepResult  `json:"steps"`
	Correlations              []WorkflowCorrelation `json:"correlations,omitempty"`
	Note                      string                `json:"note"`
}

func operationBudget(name string) (int, error) {
	switch name {
	case "response.compare":
		return 3, nil
	case "response.header_observe":
		return 1, nil
	default:
		return 0, fmt.Errorf("unsupported workflow operation: %s", name)
	}
}

// ValidateReviewedWorkflow performs a full offline preflight of every step.
// A failure must prevent all active assessment traffic, including earlier steps.
func ValidateReviewedWorkflow(plan ReviewedWorkflow) error {
	if plan.Version != 1 || len(plan.Steps) == 0 || len(plan.Steps) > 8 {
		return fmt.Errorf("workflow requires version=1 and 1-8 steps")
	}
	if plan.MaxAssessmentRequests < 1 || plan.MaxAssessmentRequests > 24 {
		return fmt.Errorf("assessment budget must be 1-24")
	}
	if !privateLiteral(plan.Target) {
		return fmt.Errorf("private literal-IP target required")
	}
	names := make(map[string]bool)
	previous := make(map[string]ReviewedWorkflowStep)
	required := 0
	validationRequired := 0
	for _, step := range plan.Steps {
		if step.ID == "" || len(step.ID) > 64 || strings.Trim(step.ID, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") != "" || names[step.ID] {
			return fmt.Errorf("invalid or duplicate step ID")
		}
		if step.DependsOn != "" && !names[step.DependsOn] {
			return fmt.Errorf("step %s: dependency must identify an earlier step", step.ID)
		}
		if step.When != "" && (step.DependsOn == "" || (step.When != "observed" && step.When != "not_observed")) {
			return fmt.Errorf("step %s: when requires an earlier dependency and observed or not_observed", step.ID)
		}
		if step.DependsOn != "" {
			parent := previous[step.DependsOn]
			if parent.FormID != step.FormID || parent.Operation != "response.compare" {
				return fmt.Errorf("step %s: dependency must refer to same-form comparison", step.ID)
			}
			binding := func(b TemplateBundle, form string) string {
				for _, t := range b.Templates {
					if t.FormID == form {
						return t.Endpoint + "\x00" + t.Parameter + "\x00" + t.SourcePage
					}
				}
				return ""
			}
			if binding(parent.Bundle, parent.FormID) == "" || binding(parent.Bundle, parent.FormID) != binding(step.Bundle, step.FormID) {
				return fmt.Errorf("step %s: dependency binding mismatch", step.ID)
			}
		}
		names[step.ID] = true
		previous[step.ID] = step
		if step.Templates == "" {
			return fmt.Errorf("step %s needs a reviewed template file", step.ID)
		}
		budget, err := operationBudget(step.Operation)
		if err != nil {
			return err
		}
		required += budget
		// Each executor revalidates all eligible GET templates in its bundle.
		pages := map[string]bool{}
		for _, t := range step.Bundle.Templates {
			if t.Decision == "candidate_unverified" && t.Method == "GET" && (t.Operation == "response.compare" || t.Operation == "response.header_observe") && t.SourcePage != "" {
				pages[t.SourcePage] = true
			}
		}
		validationRequired += len(pages)
		if err := ValidateTemplates(step.Bundle); err != nil {
			return fmt.Errorf("step %s: %w", step.ID, err)
		}
		if step.Bundle.Target != plan.Target {
			return fmt.Errorf("step %s: target mismatch", step.ID)
		}
		if step.FormID == "" {
			return fmt.Errorf("step %s: exact form ID required", step.ID)
		}
		found := 0
		for _, t := range step.Bundle.Templates {
			if t.FormID == step.FormID {
				found++
				if t.Operation != step.Operation || t.Method != "GET" || t.Decision != "candidate_unverified" || t.SourcePage == "" || len(t.Controls) != 1 || t.Controls[0].Name != t.Parameter || t.Controls[0].Disabled || t.Controls[0].Role != "assessment_input" {
					return fmt.Errorf("step %s: reviewed GET binding incompatible", step.ID)
				}
			}
		}
		if found != 1 {
			return fmt.Errorf("step %s: missing or ambiguous form ID", step.ID)
		}
		if !harmlessGETValue.MatchString(step.Baseline) {
			return fmt.Errorf("step %s: invalid harmless baseline", step.ID)
		}
		if step.Operation == "response.compare" && (!harmlessGETValue.MatchString(step.Changed) || step.Baseline == step.Changed) {
			return fmt.Errorf("step %s: comparison needs different harmless changed value", step.ID)
		}
		if step.Operation == "response.header_observe" && step.Changed != "" {
			return fmt.Errorf("step %s: header observation does not accept changed input", step.ID)
		}
	}
	if required+validationRequired > 48 {
		return fmt.Errorf("workflow exceeds network cap of 48")
	}
	if plan.MaxNetworkRequests != 0 {
		if plan.MaxNetworkRequests < 1 || plan.MaxNetworkRequests > 48 || plan.MaxNetworkRequests < required+validationRequired {
			return fmt.Errorf("network request budget insufficient or exceeds 48: need %d", required+validationRequired)
		}
	}
	if required > plan.MaxAssessmentRequests {
		return fmt.Errorf("workflow budget insufficient: need %d, approved %d", required, plan.MaxAssessmentRequests)
	}
	return nil
}

// ExecuteReviewedWorkflow stops after the first non-observed result or error.
// Assessment-request budgets are pre-reserved using each operation's maximum.
// Runtime form checks count toward the total network cap, separately from
// the historical assessment-request budget.
func ExecuteReviewedWorkflow(ctx context.Context, plan ReviewedWorkflow, authorizeLab, active bool, timeout time.Duration) (WorkflowExecution, error) {
	for _, step := range plan.Steps {
		if step.When != "" {
			return WorkflowExecution{}, fmt.Errorf("conditional steps require explicitly opted-in conditional execution")
		}
	}
	return executeWorkflow(ctx, plan, authorizeLab, active, timeout, false)
}

// ExecuteConditionalWorkflow is opt-in, requires the same explicit lab approval,
// and only branches on verified previous same-binding comparison evidence.
// It does not support arbitrary commands, requests, or exploit chaining.
func ExecuteConditionalWorkflow(ctx context.Context, plan ReviewedWorkflow, authorizeLab, active bool, timeout time.Duration) (WorkflowExecution, error) {
	return executeWorkflow(ctx, plan, authorizeLab, active, timeout, true)
}
func executeWorkflow(ctx context.Context, plan ReviewedWorkflow, authorizeLab, active bool, timeout time.Duration, conditional bool) (WorkflowExecution, error) {
	if !authorizeLab || !active {
		return WorkflowExecution{}, fmt.Errorf("both -authorize-lab and -active are required")
	}
	if timeout <= 0 || timeout > 15*time.Second {
		return WorkflowExecution{}, fmt.Errorf("timeout must be between 0 and 15s")
	}
	if err := ValidateReviewedWorkflow(plan); err != nil {
		return WorkflowExecution{}, err
	}
	networkLimit := plan.MaxNetworkRequests
	if networkLimit == 0 { // v0.80 backward compatibility; derived conservative cap.
		networkLimit = plan.MaxAssessmentRequests
		for _, step := range plan.Steps {
			pages := map[string]bool{}
			for _, t := range step.Bundle.Templates {
				if t.Decision == "candidate_unverified" && t.Method == "GET" && (t.Operation == "response.compare" || t.Operation == "response.header_observe") && t.SourcePage != "" {
					pages[t.SourcePage] = true
				}
			}
			networkLimit += len(pages)
		}
		if networkLimit > 48 {
			networkLimit = 48
		}
	}
	counter := &workflowNetworkBudget{limit: networkLimit}
	ctx = context.WithValue(ctx, workflowBudgetKey{}, counter)
	out := WorkflowExecution{MaxNetworkRequests: networkLimit, Target: plan.Target, Mode: "reviewed_bounded_workflow", Decision: "completed", MaxAssessmentRequests: plan.MaxAssessmentRequests, Steps: make([]WorkflowStepResult, 0, len(plan.Steps)), Note: "All attempted HTTP requests count toward the total network budget, including live form revalidation. No vulnerability is confirmed."}
	observations := map[string]WorkflowStepResult{}
	if conditional {
		out.Mode = "reviewed_conditional_workflow"
		out.Note = "Opt-in conditional execution: same-binding verified observations only; inconclusive results fail closed. No vulnerability confirmed."
	}
	for _, step := range plan.Steps {
		if conditional && step.DependsOn != "" {
			parent, ok := observations[step.DependsOn]
			wanted := step.When
			if wanted == "" {
				wanted = "observed"
			}
			observed := ok && parent.Assessment != nil && parent.Assessment.Verification.Outcome == "behavior_observed" && parent.Assessment.Decision == "comparison_observed" && parent.Operation == "response.compare"
			negative := ok && parent.Assessment != nil && parent.Assessment.Verification.Outcome == "no_difference_observed" && parent.Assessment.Decision == "inconclusive" && parent.Operation == "response.compare"
			if !((wanted == "observed" && observed) || (wanted == "not_observed" && negative)) {
				out.SkippedSteps = append(out.SkippedSteps, step.ID)
				continue
			}
		}
		max, _ := operationBudget(step.Operation)
		if out.AssessmentRequests+max > plan.MaxAssessmentRequests {
			out.Decision = "stopped_budget"
			break
		}
		assessed, err := ExecuteRegisteredOperation(ctx, step.Bundle, OperationRequest{Operation: step.Operation, FormID: step.FormID, Baseline: step.Baseline, Changed: step.Changed, AuthorizeLab: true, Active: true, Timeout: timeout})
		entry := WorkflowStepResult{ID: step.ID, DependsOn: step.DependsOn, Operation: step.Operation}
		if err != nil {
			entry.Decision = "execution_error"
			entry.Reason = err.Error()
			out.Steps = append(out.Steps, entry)
			out.Decision = "stopped_error"
			break
		}
		if assessed.Requests < 0 || assessed.Requests > max {
			entry.Decision = "execution_error"
			entry.Reason = "executor exceeded declared budget"
			out.Steps = append(out.Steps, entry)
			out.Decision = "stopped_error"
			break
		}
		entry.Decision = assessed.Decision
		entry.Reason = assessed.Reason
		entry.AssessmentRequests = assessed.Requests
		entry.Assessment = &assessed
		out.AssessmentRequests += assessed.Requests
		entry.NetworkRequests = counter.count() - out.NetworkRequests
		out.NetworkRequests = counter.count()
		out.Steps = append(out.Steps, entry)
		observations[step.ID] = entry
		if !conditional && assessed.Verification.Outcome != "behavior_observed" {
			out.Decision = "stopped_inconclusive"
			break
		}
	}
	out.NetworkRequests = counter.count()
	_, out.RuntimeValidationRequests, out.AssessmentRequestAttempts = counter.counts()
	if !conditional {
		for _, step := range plan.Steps[len(out.Steps):] {
			out.SkippedSteps = append(out.SkippedSteps, step.ID)
		}
	}
	if conditional && out.Decision == "completed" && len(out.SkippedSteps) > 0 {
		out.Decision = "completed_with_skips"
	}
	out.Correlations = CorrelateReviewedWorkflow(plan, out)
	return out, nil
}
