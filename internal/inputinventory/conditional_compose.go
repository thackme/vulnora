package inputinventory

import "fmt"

// ComposeConditionalCandidates selects eligible operations from independently
// collected inventory and templates, then adds an explicit same-binding
// observation dependency. This is strictly offline candidate generation:
// no active requests and no authority to execute the generated plan.
// Unsupported POST / non-GET operations remain in the skipped review list.
func ComposeConditionalCandidates(inv Inventory, templates TemplateBundle, baseline, changed string, maxForms int) (Composition, error) {
	out, err := ComposeWorkflow(inv, templates, baseline, changed, maxForms)
	if err != nil {
		return Composition{}, err
	}
	if len(out.Workflow.Steps) != 2*len(out.Candidates) {
		return Composition{}, fmt.Errorf("unexpected composed step count")
	}
	for i := 0; i < len(out.Workflow.Steps); i += 2 {
		compare := out.Workflow.Steps[i]
		dependent := &out.Workflow.Steps[i+1]
		if compare.Operation != "response.compare" || dependent.Operation != "response.header_observe" || compare.FormID != dependent.FormID {
			return Composition{}, fmt.Errorf("unsupported composition dependency at index %d", i)
		}
		dependent.DependsOn = compare.ID
		dependent.When = "observed"
	}
	if err := ValidateReviewedWorkflow(out.Workflow); err != nil {
		return Composition{}, fmt.Errorf("conditional candidate validation: %w", err)
	}
	out.Mode = "offline_conditional_candidate_selection"
	out.Note = "Offline auto-selection of eligible GET input contracts, with same-binding observed-only dependencies. This is an unapproved candidate, not a vulnerability finding or execution permission; review and explicitly authorize separately. No HTTP requests made."
	return out, nil
}
