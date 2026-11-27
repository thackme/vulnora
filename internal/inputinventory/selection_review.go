package inputinventory

// SelectionReview is a non-executable audit of compatibility decisions. It
// does not introduce operations, authorize requests, or establish findings.
type SelectionReviewRow struct {
	FormID    string `json:"form_id,omitempty"`
	Method    string `json:"method"`
	Endpoint  string `json:"endpoint"`
	Parameter string `json:"parameter"`
	Decision  string `json:"decision"`
	Reason    string `json:"reason"`
}

type DependencyReviewRow struct {
	From   string `json:"from"`
	To     string `json:"to"`
	Status string `json:"status"`
	Reason string `json:"reason"`
}

type SelectionReview struct {
	Rows         []SelectionReviewRow  `json:"rows"`
	Dependencies []DependencyReviewRow `json:"dependency_review"`
	Note         string                `json:"note"`
}

// ReviewSelection accounts for every inventory row after existing composition
// validation. Dependency entries describe review ordering only, not execution.
func ReviewSelection(inv Inventory, c Composition) SelectionReview {
	out := SelectionReview{Rows: []SelectionReviewRow{}, Dependencies: []DependencyReviewRow{}, Note: "Offline compatibility and dependency review only. No execution, vulnerability confirmation or authorization."}
	key := func(form, method, endpoint, parameter, page string) string {
		return form + "\x00" + method + "\x00" + endpoint + "\x00" + parameter + "\x00" + page
	}
	selected := map[string]bool{}
	prior := map[string]string{}
	if len(c.Workflow.Steps) > 0 && c.Target == inv.Target && ValidateReviewedWorkflow(c.Workflow) == nil {
		for _, step := range c.Workflow.Steps {
			for _, binding := range step.Bundle.Templates {
				if binding.FormID != step.FormID || binding.Decision != "candidate_unverified" {
					continue
				}
				k := key(binding.FormID, binding.Method, binding.Endpoint, binding.Parameter, binding.SourcePage)
				if step.Operation == "response.compare" {
					selected[k] = true
					prior[k] = step.ID
				}
				if step.Operation == "response.header_observe" && prior[k] != "" {
					if step.DependsOn == prior[k] && step.When == "observed" {
						out.Dependencies = append(out.Dependencies, DependencyReviewRow{prior[k], step.ID, "conditional_candidate_review", "Generated observed-only dependency on the same reviewed binding. Execution requires separate authorization and opt-in conditional mode."})
					} else {
						out.Dependencies = append(out.Dependencies, DependencyReviewRow{prior[k], step.ID, "review_only", "Same reviewed binding; observations may be compared after independent authorized testing. Not an execution dependency."})
					}
				}
			}
		}
	}
	for _, in := range inv.Inputs {
		r := SelectionReviewRow{in.FormID, in.Method, in.Endpoint, in.Parameter, "manual_review", "No compatible selected template; review scope and contract."}
		if in.Decision == "needs_approval" {
			r.Decision = "needs_approval"
			r.Reason = "Original inventory requires explicit approval."
		}
		if in.Decision == "candidate_only" && !in.Disabled && in.Method == "GET" && in.ControlRole == "testable_input" && selected[key(in.FormID, in.Method, in.Endpoint, in.Parameter, in.SourcePage)] {
			r.Decision = "candidate_review"
			r.Reason = "Existing bounded comparison contract selected; not authorized or verified."
		}
		out.Rows = append(out.Rows, r)
	}
	return out
}
