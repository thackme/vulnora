package inputinventory

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// HeaderObservation records only presence/absence of a small fixed set of
// response headers. No arbitrary header values, credentials or bodies are stored.
type HeaderObservation struct {
	HTTPStatus  int              `json:"http_status"`
	ContentType string           `json:"content_type,omitempty"`
	Headers     []HeaderPresence `json:"headers"`
	Note        string           `json:"note"`
}
type HeaderPresence struct {
	Name       string `json:"name"`
	Present    bool   `json:"present"`
	Applicable bool   `json:"applicable"`
}

// HeaderTemplates creates an offline operator-reviewable variant of a *single*
// already discovered and validated GET form. No network access occurs here.
// The resulting template must be separately selected and authorized at runtime.
func HeaderTemplates(bundle TemplateBundle, formID string) (TemplateBundle, error) {
	if err := ValidateTemplates(bundle); err != nil {
		return TemplateBundle{}, err
	}
	if formID == "" {
		return TemplateBundle{}, fmt.Errorf("exact form-id required")
	}
	var chosen *RequestTemplate
	for i := range bundle.Templates {
		t := &bundle.Templates[i]
		if t.FormID != formID {
			continue
		}
		if chosen != nil {
			return TemplateBundle{}, fmt.Errorf("ambiguous form ID")
		}
		chosen = t
	}
	if chosen == nil {
		return TemplateBundle{}, fmt.Errorf("form ID not found")
	}
	if chosen.Decision != "candidate_unverified" || chosen.Method != "GET" || chosen.Operation != "response.compare" || chosen.SourcePage == "" || len(chosen.Controls) != 1 || chosen.Controls[0].Name != chosen.Parameter || chosen.Controls[0].Disabled || chosen.Controls[0].Role != "assessment_input" {
		return TemplateBundle{}, fmt.Errorf("only a precise single-input GET response.compare candidate may be rebound for header observation")
	}
	clone := *chosen
	clone.Operation = "response.header_observe"
	clone.Reason = "offline header observation candidate; independent operator approval and runtime revalidation still required"
	clone.MissingPrerequisites = append(append([]string{}, chosen.MissingPrerequisites...), "explicit_header_observation_review")
	out := TemplateBundle{Target: bundle.Target, Mode: bundle.Mode, Templates: []RequestTemplate{clone}, Summary: TemplateSummary{Total: 1, CandidateUnverified: 1}, Note: "Offline review template for one GET header observation. No approval or vulnerability finding is implied."}
	return out, ValidateTemplates(out)
}

func executeGETHeaderObservation(ctx context.Context, bundle TemplateBundle, req OperationRequest) (GETAssessment, error) {
	if !harmlessGETValue.MatchString(req.Baseline) {
		return GETAssessment{}, fmt.Errorf("header observation requires one harmless baseline (1-64 safe ASCII characters)")
	}
	var selected *RequestTemplate
	for i := range bundle.Templates {
		if bundle.Templates[i].FormID == req.FormID {
			selected = &bundle.Templates[i]
		}
	}
	out := GETAssessment{Target: bundle.Target, FormID: req.FormID, Operation: "response.header_observe", Decision: "blocked", Note: "Header presence is configuration evidence only, not vulnerability confirmation; response bodies and arbitrary headers are not exported.", Verification: VerificationContract{Kind: "header_presence", Outcome: "not_assessed", Note: "Presence or absence alone does not establish a vulnerability."}}
	if selected == nil {
		return out, fmt.Errorf("selected form missing")
	}
	out.Endpoint = selected.Endpoint
	out.Parameter = selected.Parameter
	if selected.Method != "GET" || selected.Decision != "candidate_unverified" || selected.Operation != "response.header_observe" || selected.SourcePage == "" || len(selected.Controls) != 1 || selected.Controls[0].Name != selected.Parameter || selected.Controls[0].Disabled || selected.Controls[0].Role != "assessment_input" {
		out.Reason = "only a single-input reviewed GET header-observation candidate is eligible"
		return out, nil
	}
	runtime, err := RuntimeValidate(ctx, bundle, true, req.Timeout)
	if err != nil {
		return out, err
	}
	matched := false
	for _, c := range runtime.Checks {
		if c.FormID == req.FormID && c.Endpoint == selected.Endpoint && c.Parameter == selected.Parameter && c.Decision == "runtime_form_matched" {
			matched = true
		}
	}
	if !matched {
		out.Reason = "runtime form contract mismatch; no assessment GET sent"
		return out, nil
	}
	root, _ := url.Parse(bundle.Target)
	ep, err := url.Parse(selected.Endpoint)
	if err != nil || !privateLiteral(selected.Endpoint) || ep.Scheme != root.Scheme || !strings.EqualFold(ep.Host, root.Host) {
		out.Reason = "endpoint outside private same-origin scope"
		return out, nil
	}
	q := url.Values{}
	q.Set(selected.Parameter, req.Baseline)
	ep.RawQuery = q.Encode()
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	client := &http.Client{Transport: transport, Timeout: req.Timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, ep.String(), nil)
	if err != nil {
		return out, err
	}
	request.Header.Set("Accept", "text/html")
	if err := countWorkflowRequest(ctx, "assessment"); err != nil {
		return out, err
	}
	response, err := client.Do(request)
	if err != nil {
		out.Reason = "assessment GET failed"
		return out, nil
	}
	defer response.Body.Close()
	out.Requests = 1
	// Drain at most 1 MiB to release connections, but never retain the body.
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 1<<20))
	names := []string{"Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy", "Strict-Transport-Security"}
	observations := make([]HeaderPresence, 0, len(names))
	for _, name := range names {
		observations = append(observations, HeaderPresence{Name: name, Present: response.Header.Get(name) != "", Applicable: name != "Strict-Transport-Security" || root.Scheme == "https"})
	}
	out.HeaderObservation = &HeaderObservation{HTTPStatus: response.StatusCode, ContentType: response.Header.Get("Content-Type"), Headers: observations, Note: "Header presence only, no security policy interpretation or vulnerability confirmation."}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		out.Decision = "inconclusive"
		out.Reason = "non-2xx response prevents configuration observation"
		out.Verification.Outcome = "inconclusive"
		return out, nil
	}
	out.Decision = "header_observed"
	out.Reason = "one scoped GET header-presence observation completed"
	out.Verification.Outcome = "behavior_observed"
	out.Verification.Requirements = []VerificationRequirement{{Name: "runtime_form_matched", Met: true, Detail: "reviewed form matched current HTML"}, {Name: "successful_http_response", Met: true, Detail: "HTTP 2xx response"}, {Name: "one_bounded_get", Met: true, Detail: "one GET request for header observation"}}
	return out, nil
}
