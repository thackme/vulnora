package inputinventory

import (
	"fmt"
	"net/url"
	"sort"
	"strings"
)

// RequestTemplate is a value-free, NON-EXECUTABLE description of an HTTP form
// contract. It is never permission to submit a request.
type RequestTemplate struct {
	FormID               string            `json:"form_id,omitempty"`
	SourcePage           string            `json:"source_page,omitempty"`
	Method               string            `json:"method"`
	Endpoint             string            `json:"endpoint"`
	Parameter            string            `json:"parameter"`
	Operation            string            `json:"operation,omitempty"`
	Enctype              string            `json:"enctype"`
	Decision             string            `json:"decision"`
	Reason               string            `json:"reason"`
	Controls             []TemplateControl `json:"controls"`
	MissingPrerequisites []string          `json:"missing_prerequisites"`
}
type TemplateControl struct {
	Name     string `json:"name"`
	Role     string `json:"role"`
	Type     string `json:"type,omitempty"`
	Required bool   `json:"required,omitempty"`
	Disabled bool   `json:"disabled,omitempty"`
	// Values are deliberately never represented in this type.
}
type TemplateBundle struct {
	Target    string            `json:"target"`
	Mode      string            `json:"mode"`
	Templates []RequestTemplate `json:"templates"`
	Summary   TemplateSummary   `json:"summary"`
	Note      string            `json:"note"`
}
type TemplateSummary struct {
	Total               int `json:"total"`
	CandidateUnverified int `json:"candidate_unverified"`
	NeedsReview         int `json:"needs_review"`
	Blocked             int `json:"blocked"`
}

func templateKey(method, endpoint, parameter string) string {
	return method + "\x00" + endpoint + "\x00" + parameter
}
func templateGroup(method, endpoint string) string { return method + "\x00" + endpoint }
func validTemplateURL(raw string) bool {
	u, e := url.Parse(raw)
	return e == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" && u.User == nil && u.RawQuery == "" && u.Fragment == "" && u.RawFragment == "" && u.String() == raw
}

// validFormSourceURL permits a discovered page query because the page URL
// must be replayed exactly to locate its form. Unlike a request endpoint,
// a source page can legitimately contain query parameters. Fragments,
// credentials and non-canonical URLs remain prohibited.
func validFormSourceURL(raw string) bool {
	u, e := url.Parse(raw)
	return e == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" &&
		u.User == nil && u.Fragment == "" && u.RawFragment == "" && u.String() == raw
}
func appendUnique(a []string, s string) []string {
	for _, v := range a {
		if v == s {
			return a
		}
	}
	return append(a, s)
}

func BuildTemplates(inv Inventory, plan BindingPlan) (TemplateBundle, error) {
	if inv.Target == "" || inv.Target != plan.Target {
		return TemplateBundle{}, fmt.Errorf("inventory and plan targets must match")
	}
	out := TemplateBundle{Target: inv.Target, Mode: "offline_non_executable_request_contracts", Note: "No submitted values, credentials, cookies, payloads, approval, or executable requests are produced. A template is not authorization or vulnerability evidence."}
	byKey := map[string]Input{}
	groups := map[string][]Input{}
	for _, in := range inv.Inputs {
		if in.Method != "GET" && in.Method != "POST" {
			return TemplateBundle{}, fmt.Errorf("unsupported inventory method")
		}
		if !validTemplateURL(in.Endpoint) || strings.TrimSpace(in.Parameter) == "" {
			return TemplateBundle{}, fmt.Errorf("invalid inventory endpoint or field")
		}
		key := templateKey(in.Method, in.Endpoint, in.Parameter)
		if _, ok := byKey[key]; ok {
			return TemplateBundle{}, fmt.Errorf("duplicate inventory input")
		}
		byKey[key] = in
		groups[templateGroup(in.Method, in.Endpoint)] = append(groups[templateGroup(in.Method, in.Endpoint)], in)
	}
	used := map[string]bool{}
	for _, p := range plan.Proposals {
		key := templateKey(p.Method, p.Endpoint, p.Parameter)
		in, ok := byKey[key]
		if !ok || used[key] {
			return TemplateBundle{}, fmt.Errorf("plan includes missing or duplicate input")
		}
		used[key] = true
		if p.FormID != in.FormID {
			return TemplateBundle{}, fmt.Errorf("plan form identity does not match inventory")
		}
		if p.Decision == "candidate_unverified" && (in.Decision != "candidate_only" || p.Operation == "" || in.Method != "GET" || len(in.CandidateOperations) != 1 || in.CandidateOperations[0] != p.Operation) {
			return TemplateBundle{}, fmt.Errorf("candidate not supported by inventory")
		}
		t := RequestTemplate{FormID: in.FormID, SourcePage: in.SourcePage, Method: in.Method, Endpoint: in.Endpoint, Parameter: in.Parameter, Enctype: in.FormEnctype, Operation: p.Operation, Decision: "blocked_manual_review", Reason: "input is not an approved assessment candidate", MissingPrerequisites: []string{"explicit_operator_approval", "verified_complete_form_contract", "approved_scope", "non_destructive_test_controls"}}
		if in.Category == "ambiguous_form_binding" {
			t.MissingPrerequisites = appendUnique(t.MissingPrerequisites, "exact_form_selection_required")
		}
		if t.Enctype == "" {
			t.Enctype = "unknown"
		}
		if in.ControlRole == "submit_control" || in.ControlRole == "support_field" || in.Disabled || in.Decision == "manual_review" {
			t.Operation = ""
			t.Reason = "support, disabled, sensitive or unclassified input cannot be assessed independently"
		} else if p.Decision == "candidate_unverified" {
			t.Decision = "candidate_unverified"
			t.Reason = "matching operation is an unverified hint, not an executable request"
			t.MissingPrerequisites = append([]string{"explicit_operator_approval", "verified_complete_form_contract", "approved_scope"}, p.MissingPrerequisites...)
		} else if p.Decision == "needs_request_template" {
			t.Decision = "needs_review"
			t.Reason = "POST can change state; complete request semantics and independent approval required"
		}
		peers := groups[templateGroup(in.Method, in.Endpoint)]
		if in.Category == "ambiguous_form_binding" {
			peers = []Input{in}
		}
		// All known fields are listed by name/role only; no values are serialized.
		for _, f := range peers {
			role := f.ControlRole
			if role == "" {
				role = "unknown"
			}
			if f.Parameter == in.Parameter && role != "submit_control" && role != "support_field" && !f.Disabled {
				role = "assessment_input"
			}
			if f.FormEnctype != "" && in.FormEnctype != "" && f.FormEnctype != in.FormEnctype {
				return TemplateBundle{}, fmt.Errorf("conflicting encodings on one form endpoint")
			}
			t.Controls = append(t.Controls, TemplateControl{Name: f.Parameter, Role: role, Type: f.ControlType, Required: f.Required, Disabled: f.Disabled})
			if f.ControlRole == "support_field" {
				t.MissingPrerequisites = appendUnique(t.MissingPrerequisites, "runtime_support_field_values_required")
			}
			if f.ControlRole == "submit_control" {
				t.MissingPrerequisites = appendUnique(t.MissingPrerequisites, "runtime_submit_control_value_required")
			}
			if f.ControlRole == "" {
				t.MissingPrerequisites = appendUnique(t.MissingPrerequisites, "missing_control_metadata")
			}
		}
		sort.Slice(t.Controls, func(i, j int) bool { return t.Controls[i].Name < t.Controls[j].Name })
		switch t.Decision {
		case "candidate_unverified":
			out.Summary.CandidateUnverified++
		case "needs_review":
			out.Summary.NeedsReview++
		default:
			out.Summary.Blocked++
		}
		out.Templates = append(out.Templates, t)
	}
	if len(used) != len(byKey) {
		return TemplateBundle{}, fmt.Errorf("plan does not cover every inventory input")
	}
	out.Summary.Total = len(out.Templates)
	return out, nil
}

// ValidateTemplates checks a serialized bundle. It does NOT validate approval,
// current authentication, actual form values, or safe execution against a target.
func ValidateTemplates(b TemplateBundle) error {
	if b.Mode != "offline_non_executable_request_contracts" || b.Target == "" || !validTemplateURL(b.Target) {
		return fmt.Errorf("invalid offline request-template bundle")
	}
	if len(b.Templates) != b.Summary.Total {
		return fmt.Errorf("template count mismatch")
	}
	seen := map[string]bool{}
	summary := TemplateSummary{Total: len(b.Templates)}
	for _, t := range b.Templates {
		if t.Method != "GET" && t.Method != "POST" {
			return fmt.Errorf("unsupported method")
		}
		if !validTemplateURL(t.Endpoint) || t.Parameter == "" || t.Enctype == "" {
			return fmt.Errorf("invalid request-template descriptor")
		}
		target, e1 := url.Parse(b.Target)
		endpoint, e2 := url.Parse(t.Endpoint)
		if e1 != nil || e2 != nil || !strings.EqualFold(target.Host, endpoint.Host) || target.Scheme != endpoint.Scheme {
			return fmt.Errorf("endpoint outside target origin")
		}
		key := templateKey(t.Method, t.Endpoint, t.Parameter)
		if seen[key] {
			return fmt.Errorf("duplicate template")
		}
		seen[key] = true
		if t.SourcePage != "" {
			page, pe := url.Parse(t.SourcePage)
			if pe != nil || !validFormSourceURL(t.SourcePage) || !strings.EqualFold(page.Host, target.Host) || page.Scheme != target.Scheme || t.FormID == "" {
				return fmt.Errorf("invalid form source page")
			}
		}
		if t.FormID != "" && (len(t.FormID) != 21 || !strings.HasPrefix(t.FormID, "form_") || strings.Trim(t.FormID[5:], "0123456789abcdef") != "") {
			return fmt.Errorf("invalid form identity")
		}
		if len(t.MissingPrerequisites) == 0 {
			return fmt.Errorf("template missing safety prerequisites")
		}
		found := false
		fields := map[string]bool{}
		for _, c := range t.Controls {
			if c.Name == "" || fields[c.Name] {
				return fmt.Errorf("invalid duplicate form control")
			}
			fields[c.Name] = true
			if c.Name == t.Parameter {
				found = true
			}
		}
		if !found {
			return fmt.Errorf("assessment parameter absent from form contract")
		}
		switch t.Decision {
		case "candidate_unverified":
			if t.Method != "GET" || t.Operation == "" {
				return fmt.Errorf("invalid candidate binding")
			}
			summary.CandidateUnverified++
		case "needs_review":
			if t.Method != "POST" || t.Operation != "" {
				return fmt.Errorf("invalid reviewed template")
			}
			summary.NeedsReview++
		case "blocked_manual_review":
			if t.Operation != "" {
				return fmt.Errorf("blocked template cannot bind operation")
			}
			summary.Blocked++
		default:
			return fmt.Errorf("unrecognized template decision")
		}
	}
	if summary != b.Summary {
		return fmt.Errorf("template summary mismatch")
	}
	return nil
}
