package inputinventory

import (
	"fmt"
	"strings"
)

// PreparedRequest describes an operator review decision; never a runnable request.
// In particular it contains no cookies, tokens, form values, or payloads.
type PreparedRequest struct {
	FormID             string            `json:"form_id,omitempty"`
	SourcePage         string            `json:"source_page,omitempty"`
	Method             string            `json:"method"`
	Endpoint           string            `json:"endpoint"`
	Parameter          string            `json:"parameter"`
	Operation          string            `json:"operation,omitempty"`
	Decision           string            `json:"decision"`
	SupportingControls []TemplateControl `json:"supporting_controls"`
	Outstanding        []string          `json:"outstanding"`
}
type Preparation struct {
	Target   string            `json:"target"`
	Mode     string            `json:"mode"`
	Requests []PreparedRequest `json:"requests"`
	Note     string            `json:"note"`
	Summary  struct {
		Total                    int `json:"total"`
		NeedsRuntimeConfirmation int `json:"needs_runtime_confirmation"`
		NeedsManualReview        int `json:"needs_manual_review"`
		Blocked                  int `json:"blocked"`
	} `json:"summary"`
}

func Prepare(b TemplateBundle) (Preparation, error) {
	if err := ValidateTemplates(b); err != nil {
		return Preparation{}, err
	}
	out := Preparation{Target: b.Target, Mode: "offline_review_only", Note: "No HTTP requests, field values, secrets, payloads or authorization. This is not an executable request and does not establish safety or vulnerability."}
	for _, t := range b.Templates {
		p := PreparedRequest{FormID: t.FormID, SourcePage: t.SourcePage, Method: t.Method, Endpoint: t.Endpoint, Parameter: t.Parameter, Operation: t.Operation, SupportingControls: append([]TemplateControl{}, t.Controls...), Outstanding: append([]string{}, t.MissingPrerequisites...)}
		switch {
		case t.Decision == "blocked_manual_review":
			p.Decision = "blocked"
			out.Summary.Blocked++
		case t.Decision == "needs_review":
			p.Decision = "needs_manual_review"
			out.Summary.NeedsManualReview++
		case t.FormID == "" && t.Enctype != "unknown":
			// A discovered HTML form without a precise identity cannot safely be rebound.
			p.Decision = "needs_manual_review"
			p.Outstanding = appendUnique(p.Outstanding, "exact_form_identity_required")
			out.Summary.NeedsManualReview++
		case t.Decision == "candidate_unverified":
			p.Decision = "needs_runtime_confirmation"
			if t.FormID == "" {
				p.Outstanding = appendUnique(p.Outstanding, "exact_form_or_query_binding_required")
			}
			p.Outstanding = appendUnique(p.Outstanding, "approved_baseline_values_required")
			p.Outstanding = appendUnique(p.Outstanding, "runtime_authentication_and_form_state_required")
			out.Summary.NeedsRuntimeConfirmation++
		default:
			return Preparation{}, fmt.Errorf("unrecognized template state")
		}
		// This code must never expose runtime values. Reject malformed role descriptors.
		for _, c := range p.SupportingControls {
			if strings.ContainsAny(c.Name, "\r\n\x00") {
				return Preparation{}, fmt.Errorf("invalid control name")
			}
		}
		out.Requests = append(out.Requests, p)
	}
	out.Summary.Total = len(out.Requests)
	return out, nil
}
