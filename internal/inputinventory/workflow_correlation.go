package inputinventory

// WorkflowCorrelation is an observational relationship, not an exploit chain.
// Only identifiers and classified outcomes are propagated, never response data.
type WorkflowCorrelation struct {
	From string `json:"from"`
	To string `json:"to"`
	Outcome string `json:"outcome"`
	Reason string `json:"reason"`
}

// CorrelateReviewedWorkflow evaluates explicit dependency edges offline.
// It cannot schedule operations or authorize requests.
func CorrelateReviewedWorkflow(plan ReviewedWorkflow, result WorkflowExecution) []WorkflowCorrelation {
	entries := map[string]WorkflowStepResult{}
	duplicates := map[string]bool{}
	for _, entry := range result.Steps {
		if _, exists := entries[entry.ID]; exists {
			duplicates[entry.ID] = true
		}
		entries[entry.ID] = entry
	}
	var edges []WorkflowCorrelation
	prior := map[string]ReviewedWorkflowStep{}
	for _, step := range plan.Steps {
		if step.DependsOn != "" {
			edge := WorkflowCorrelation{From: step.DependsOn, To: step.ID, Outcome: "inconclusive", Reason: "dependency evidence incomplete or inconsistent"}
			parent, parentOK := prior[step.DependsOn]
			a, aOK := entries[step.DependsOn]
			b, bOK := entries[step.ID]
			if parentOK && !duplicates[step.DependsOn] && !duplicates[step.ID] && result.Target == plan.Target {
				if !bOK {
					edge.Outcome = "not_assessed"
					edge.Reason = "dependent step has no recorded result"
				} else if aOK && b.DependsOn == step.DependsOn && matchingObservation(parent, a, plan.Target) && matchingObservation(step, b, plan.Target) {
					if a.Assessment.Endpoint == b.Assessment.Endpoint && a.Assessment.Parameter == b.Assessment.Parameter && a.Assessment.FormID == b.Assessment.FormID {
						edge.Outcome = "related_observations"
						edge.Reason = "both explicit steps observed behavior on the same reviewed binding; exploitability not established"
					} else {
						edge.Reason = "observations apply to different reviewed bindings"
					}
				}
			}
			edges = append(edges, edge)
		}
		prior[step.ID] = step
	}
	return edges
}

func matchingObservation(step ReviewedWorkflowStep, entry WorkflowStepResult, target string) bool {
	a := entry.Assessment
	if a == nil || entry.Operation != step.Operation || a.Operation != step.Operation || entry.DependsOn != step.DependsOn || a.Target != target || a.FormID != step.FormID || a.Verification.Outcome != "behavior_observed" || entry.Decision != a.Decision {
		return false
	}
	for _, binding := range step.Bundle.Templates {
		if binding.FormID == step.FormID && binding.Endpoint == a.Endpoint && binding.Parameter == a.Parameter && binding.Operation == step.Operation {
			return true
		}
	}
	return false
}
