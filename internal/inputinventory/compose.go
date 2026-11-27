package inputinventory

import (
	"fmt"
	"sort"
)

// Composition is an offline suggestion. Neither a generated template nor a
// workflow is an authorization to issue requests.
type Composition struct {
	Target     string                    `json:"target"`
	Mode       string                    `json:"mode"`
	Workflow   ReviewedWorkflow          `json:"workflow"`
	Bundles    map[string]TemplateBundle `json:"-"`
	Candidates []CompositionCandidate    `json:"candidates"`
	Skipped    []CompositionSkip         `json:"skipped"`
	Note       string                    `json:"note"`
}
type CompositionCandidate struct {
	FormID     string   `json:"form_id"`
	Endpoint   string   `json:"endpoint"`
	Parameter  string   `json:"parameter"`
	Operations []string `json:"operations"`
}
type CompositionSkip struct {
	FormID    string `json:"form_id,omitempty"`
	Endpoint  string `json:"endpoint"`
	Parameter string `json:"parameter"`
	Reason    string `json:"reason"`
}

// ComposeWorkflow uses previously discovered inventory and reviewed templates.
// Only the two registered, bounded GET operations are currently supported.
// Outputs are candidates; active execution still needs independent approval.
func ComposeWorkflow(inv Inventory, b TemplateBundle, baseline, changed string, maxForms int) (Composition, error) {
	return composeWorkflow(inv, b, baseline, changed, maxForms, false)
}

// ComposeCompatibilityReport inspects the same reviewed inputs as composition,
// but returns a report even when no GET candidate can be executed. No network
// calls are made and no executable workflow should be emitted for empty results.
func ComposeCompatibilityReport(inv Inventory, b TemplateBundle, baseline, changed string, maxForms int) (Composition, error) {
	return composeWorkflow(inv, b, baseline, changed, maxForms, true)
}

func composeWorkflow(inv Inventory, b TemplateBundle, baseline, changed string, maxForms int, allowEmpty bool) (Composition, error) {
	if inv.Target != b.Target || !privateLiteral(inv.Target) {
		return Composition{}, fmt.Errorf("inventory, templates and private-literal target must agree")
	}
	if err := ValidateTemplates(b); err != nil {
		return Composition{}, err
	}
	if !harmlessGETValue.MatchString(baseline) || !harmlessGETValue.MatchString(changed) || baseline == changed {
		return Composition{}, fmt.Errorf("distinct harmless baseline and changed values required (1-64 ASCII letters, digits, underscore, dash)")
	}
	if maxForms < 1 || maxForms > 4 {
		return Composition{}, fmt.Errorf("max-forms must be 1-4")
	}
	out := Composition{Target: inv.Target, Mode: "offline_candidate_composition", Bundles: map[string]TemplateBundle{}, Note: "Offline candidates only. Review every generated contract, chosen input value, scope, budget and form identity before separate operator-authorized execution. No requests made.", Workflow: ReviewedWorkflow{Version: 1, Target: inv.Target}}
	// Require a one-to-one correspondence between the selected template and
	// discovered form identity rather than trusting the serialized template alone.
	invMatches := map[string]int{}
	for _, in := range inv.Inputs {
		if in.Decision == "candidate_only" && in.Method == "GET" && in.FormID != "" && in.SourcePage != "" && in.ControlRole == "testable_input" && !in.Disabled {
			invMatches[in.FormID+"\x00"+in.Method+"\x00"+in.Endpoint+"\x00"+in.Parameter+"\x00"+in.SourcePage]++
		}
	}
	templates := append([]RequestTemplate(nil), b.Templates...)
	sort.Slice(templates, func(i, j int) bool {
		if templates[i].Endpoint != templates[j].Endpoint {
			return templates[i].Endpoint < templates[j].Endpoint
		}
		if templates[i].Parameter != templates[j].Parameter {
			return templates[i].Parameter < templates[j].Parameter
		}
		return templates[i].FormID < templates[j].FormID
	})
	for _, t := range templates {
		reason := ""
		key := t.FormID + "\x00" + t.Method + "\x00" + t.Endpoint + "\x00" + t.Parameter + "\x00" + t.SourcePage
		switch {
		case t.Decision != "candidate_unverified" || t.Method != "GET":
			reason = "not an eligible GET assessment candidate"
		case t.Operation != "response.compare":
			reason = "no registered safe composition path for this operation"
		case t.FormID == "" || t.SourcePage == "":
			reason = "missing precise form identity or source page"
		case len(t.Controls) != 1 || t.Controls[0].Role != "assessment_input" || t.Controls[0].Name != t.Parameter || t.Controls[0].Disabled:
			reason = "requires exactly one enabled assessment input"
		case invMatches[key] != 1:
			reason = "matching unique discovered input not found in inventory"
		case len(out.Candidates) >= maxForms:
			reason = "max-forms limit reached; manual review required"
		}
		if reason != "" {
			out.Skipped = append(out.Skipped, CompositionSkip{FormID: t.FormID, Endpoint: t.Endpoint, Parameter: t.Parameter, Reason: reason})
			continue
		}
		idx := len(out.Candidates) + 1
		compareName := fmt.Sprintf("candidate_%02d_compare.json", idx)
		headerName := fmt.Sprintf("candidate_%02d_headers.json", idx)
		base := TemplateBundle{Target: b.Target, Mode: b.Mode, Templates: []RequestTemplate{t}, Summary: TemplateSummary{Total: 1, CandidateUnverified: 1}, Note: "Offline candidate for reviewed input. No execution authorized."}
		if err := ValidateTemplates(base); err != nil {
			return Composition{}, err
		}
		header, err := HeaderTemplates(base, t.FormID)
		if err != nil {
			return Composition{}, err
		}
		out.Bundles[compareName] = base
		out.Bundles[headerName] = header
		out.Workflow.Steps = append(out.Workflow.Steps,
			ReviewedWorkflowStep{ID: fmt.Sprintf("input_%02d_compare", idx), Templates: compareName, FormID: t.FormID, Operation: "response.compare", Baseline: baseline, Changed: changed, Bundle: base},
			ReviewedWorkflowStep{ID: fmt.Sprintf("input_%02d_headers", idx), Templates: headerName, FormID: t.FormID, Operation: "response.header_observe", Baseline: baseline, Bundle: header},
		)
		out.Candidates = append(out.Candidates, CompositionCandidate{FormID: t.FormID, Endpoint: t.Endpoint, Parameter: t.Parameter, Operations: []string{"response.compare", "response.header_observe"}})
	}
	if len(out.Candidates) == 0 {
		if allowEmpty {
			out.Note = "No compatible GET forms; this is a non-executable compatibility report. No HTTP requests made."
			return out, nil
		}
		return out, fmt.Errorf("no compatible input candidates; no workflow emitted")
	}
	out.Workflow.MaxAssessmentRequests = 4 * len(out.Candidates)
	out.Workflow.MaxNetworkRequests = 6 * len(out.Candidates)
	if err := ValidateReviewedWorkflow(out.Workflow); err != nil {
		return Composition{}, fmt.Errorf("generated plan invalid: %w", err)
	}
	return out, nil
}
