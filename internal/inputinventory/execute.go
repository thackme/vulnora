package inputinventory

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// ComparisonEvidence contains bounded response metadata; hashes may still be sensitive for private content.
type ComparisonEvidence struct {
	Label       string `json:"label"`
	StatusCode  int    `json:"status_code"`
	BodyBytes   int    `json:"body_bytes"`
	SHA256      string `json:"body_sha256"`
	ContentType string `json:"content_type,omitempty"`
}

// VerificationContract describes which observational requirements were met.
// It does not establish a security vulnerability.
type VerificationContract struct {
	Kind         string                    `json:"kind"`
	Outcome      string                    `json:"outcome"`
	Requirements []VerificationRequirement `json:"requirements"`
	Note         string                    `json:"note"`
}
type VerificationRequirement struct {
	Name   string `json:"name"`
	Met    bool   `json:"met"`
	Detail string `json:"detail"`
}
type GETAssessment struct {
	Target                 string               `json:"target"`
	FormID                 string               `json:"form_id"`
	Endpoint               string               `json:"endpoint"`
	Parameter              string               `json:"parameter"`
	Operation              string               `json:"operation"`
	Decision               string               `json:"decision"`
	Reason                 string               `json:"reason"`
	Requests               int                  `json:"assessment_requests"`
	Evidence               []ComparisonEvidence `json:"evidence,omitempty"`
	BaselineStable         bool                 `json:"baseline_stable"`
	NormalizedChanged      bool                 `json:"normalized_content_changed"`
	InputReflectedBaseline bool                 `json:"baseline_input_reflected"`
	InputReflectedChanged  bool                 `json:"changed_input_reflected"`
	StatusChanged          bool                 `json:"status_changed,omitempty"`
	ContentChanged         bool                 `json:"content_changed,omitempty"`
	Note                   string               `json:"note"`
	Verification           VerificationContract `json:"verification"`
	Reflection             ReflectionAnalysis   `json:"reflection"`
	HeaderObservation      *HeaderObservation   `json:"header_observation,omitempty"`
}

var harmlessGETValue = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// ExecuteGETCompare is deliberately not a vulnerability detector. It accepts
// only an explicitly selected, live-matched GET form on a private literal-IP
// origin. It never follows redirects, submits POSTs, or exports response data.
func executeGETCompareBounded(ctx context.Context, bundle TemplateBundle, formID, baseline, changed string, authorizeLab, active bool, timeout time.Duration) (GETAssessment, error) {
	if !authorizeLab || !active {
		return GETAssessment{}, fmt.Errorf("both -authorize-lab and -active are required")
	}
	if !harmlessGETValue.MatchString(baseline) || !harmlessGETValue.MatchString(changed) || baseline == changed {
		return GETAssessment{}, fmt.Errorf("baseline and changed values must be different, 1-64 safe ASCII characters (letters, digits, underscore, hyphen)")
	}
	if err := ValidateTemplates(bundle); err != nil {
		return GETAssessment{}, err
	}
	if !privateLiteral(bundle.Target) {
		return GETAssessment{}, fmt.Errorf("private literal-IP target required")
	}
	var selected *RequestTemplate
	for i := range bundle.Templates {
		if bundle.Templates[i].FormID == formID {
			if selected != nil {
				return GETAssessment{}, fmt.Errorf("ambiguous form ID")
			}
			selected = &bundle.Templates[i]
		}
	}
	if selected == nil {
		return GETAssessment{}, fmt.Errorf("selected form ID not present")
	}
	out := GETAssessment{Verification: VerificationContract{Kind: "response_difference", Outcome: "not_assessed", Note: "A response difference is not proof of any vulnerability."}, Target: bundle.Target, FormID: formID, Endpoint: selected.Endpoint, Parameter: selected.Parameter, Operation: selected.Operation, Decision: "blocked", Note: "No vulnerability is confirmed by a changed response. No payloads, cookies, headers, or response bodies are exported."}
	if selected.Decision != "candidate_unverified" || selected.Method != "GET" || selected.Operation != "response.compare" || selected.SourcePage == "" {
		out.Reason = "not an eligible GET response.compare candidate"
		return out, nil
	}
	if len(selected.Controls) != 1 || selected.Controls[0].Name != selected.Parameter || selected.Controls[0].Disabled || selected.Controls[0].Role != "assessment_input" {
		out.Reason = "only single-input GET forms are supported; other form controls require complete values and review"
		return out, nil
	}
	// Re-check the current source page before sending assessment requests.
	runtime, err := RuntimeValidate(ctx, bundle, true, timeout)
	if err != nil {
		return GETAssessment{}, err
	}
	matched := false
	for _, check := range runtime.Checks {
		if check.FormID == formID && check.Endpoint == selected.Endpoint && check.Parameter == selected.Parameter && check.Decision == "runtime_form_matched" {
			matched = true
			break
		}
	}
	if !matched {
		out.Reason = "live form contract failed validation; no assessment GETs sent"
		return out, nil
	}
	root, _ := url.Parse(bundle.Target)
	ep, err := url.Parse(selected.Endpoint)
	if err != nil || !privateLiteral(selected.Endpoint) || ep.Scheme != root.Scheme || !strings.EqualFold(ep.Host, root.Host) {
		out.Reason = "endpoint violates private same-origin constraint"
		return out, nil
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	client := &http.Client{Timeout: timeout, Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var bodies [][]byte
	for i, value := range []string{baseline, changed, baseline} {
		endpoint := *ep
		q := url.Values{}
		q.Set(selected.Parameter, value)
		endpoint.RawQuery = q.Encode()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
		if err != nil {
			return GETAssessment{}, err
		}
		req.Header.Set("Accept", "text/html")
		if err := countWorkflowRequest(ctx, "assessment"); err != nil {
			return out, err
		}
		res, err := client.Do(req)
		if err != nil {
			out.Reason = "assessment request failed"
			return out, nil
		}
		data, readErr := io.ReadAll(io.LimitReader(res.Body, 1<<20+1))
		res.Body.Close()
		out.Requests++
		if readErr != nil || len(data) > 1<<20 {
			out.Reason = "response too large or unreadable"
			return out, nil
		}
		digest := sha256.Sum256(data)
		label := "baseline"
		if i == 1 {
			label = "changed"
		} else if i == 2 {
			label = "baseline_repeat"
		}
		bodies = append(bodies, data)
		out.Evidence = append(out.Evidence, ComparisonEvidence{Label: label, StatusCode: res.StatusCode, BodyBytes: len(data), SHA256: hex.EncodeToString(digest[:]), ContentType: res.Header.Get("Content-Type")})
		if res.StatusCode >= 300 && res.StatusCode < 400 {
			out.Reason = "redirect response: no authentication or assessment assertion"
			return out, nil
		}
	}
	// Interpret comparison evidence only after all three requests finish.
	// An HTTP error page or a non-text response cannot support this contract.
	success := true
	textual := true
	for _, ev := range out.Evidence {
		if ev.StatusCode < 200 || ev.StatusCode >= 300 {
			success = false
		}
		mt := strings.ToLower(strings.TrimSpace(strings.SplitN(ev.ContentType, ";", 2)[0]))
		if mt != "" && !strings.HasPrefix(mt, "text/") && mt != "application/json" && mt != "application/xml" && mt != "application/xhtml+xml" {
			textual = false
		}
	}
	out.BaselineStable = out.Evidence[0].SHA256 == out.Evidence[2].SHA256 && out.Evidence[0].StatusCode == out.Evidence[2].StatusCode
	out.InputReflectedBaseline = bytes.Contains(bodies[0], []byte(baseline))
	out.InputReflectedChanged = bytes.Contains(bodies[1], []byte(changed))
	// Context classification is observational only; never interpreted as XSS.
	// Only classify a changed response after stable, successful HTML baselines.
	if success && textual && out.BaselineStable && isHTMLContentType(out.Evidence[1].ContentType) {
		out.Reflection = analyzeHTMLReflection(bodies[1], changed)
	} else {
		out.Reflection = ReflectionAnalysis{Outcome: "not_assessed", Note: "HTML context classification requires stable successful HTML responses."}
	}
	out.NormalizedChanged = !bytes.Equal(bytes.Join(bytes.Fields(bodies[0]), []byte(" ")), bytes.Join(bytes.Fields(bodies[1]), []byte(" ")))
	out.StatusChanged = out.Evidence[0].StatusCode != out.Evidence[1].StatusCode
	out.ContentChanged = out.Evidence[0].SHA256 != out.Evidence[1].SHA256
	out.Verification.Requirements = []VerificationRequirement{
		{Name: "three_complete_responses", Met: len(out.Evidence) == 3, Detail: "baseline, changed and repeated baseline captured"},
		{Name: "successful_http_responses", Met: success, Detail: "all responses must be HTTP 2xx"},
		{Name: "textual_response_types", Met: textual, Detail: "text, JSON or XML content types required; absent type is treated as unspecified"},
		{Name: "repeatable_baseline", Met: out.BaselineStable, Detail: "baseline HTTP status and raw body SHA-256 must match"},
		{Name: "input_dependent_difference", Met: out.ContentChanged || out.StatusChanged, Detail: "changed input affects status or raw response fingerprint"},
	}
	out.Verification.Outcome = "inconclusive"
	out.Decision = "inconclusive"
	switch {
	case !success:
		out.Reason = "HTTP error response prevents reliable semantic comparison"
	case !textual:
		out.Reason = "non-text response type is outside GET semantic comparison contract"
	case !out.BaselineStable:
		out.Reason = "repeat baseline differs; dynamic responses prevent reliable comparison"
	case !(out.ContentChanged || out.StatusChanged):
		out.Reason = "stable responses show no input-dependent change"
		out.Verification.Outcome = "no_difference_observed"
	default:
		out.Decision = "comparison_observed"
		out.Verification.Outcome = "behavior_observed"
		out.Reason = "repeatable input-dependent response difference observed; this is not a vulnerability confirmation"
	}
	return out, nil
}

// ExecuteGETCompare retains compatibility with older automation while routing
// execution through the v0.78 operation registry.
func ExecuteGETCompare(ctx context.Context, bundle TemplateBundle, formID, baseline, changed string, authorizeLab, active bool, timeout time.Duration) (GETAssessment, error) {
	return ExecuteRegisteredOperation(ctx, bundle, OperationRequest{Operation: "response.compare", FormID: formID, Baseline: baseline, Changed: changed, AuthorizeLab: authorizeLab, Active: active, Timeout: timeout})
}
