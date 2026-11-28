package r3application

import (
	"fmt"
	"net/http"
	"strings"
)

// ExtensionControl is a separately approved, inert upload policy check.
// Every file is fresh and contains only a PNG marker or inert text.
// Expected is the operator's declared policy, not independently proven server policy.
type ExtensionControl struct {
	Extension    string `json:"extension"`
	Profile      string `json:"profile"`
	Expected     string `json:"expected"`
	RejectMarker string `json:"reject_marker,omitempty"`
}

// ExtensionResult carries only a fresh inert filename and metadata, never
// any uploaded file bytes, response body, or cookie values.
type ExtensionResult struct {
	Extension  string
	Profile    string
	Expected   string
	Outcome    string
	Comparison string
	Reason     string
	HTTPStatus int
	GeneratedFilename string
	RetrievalStatus int
	RetrievalVerified bool
}

func (a Approval) validateExtensionControls() error {
	if len(a.ExtensionControls) > 4 {
		return fmt.Errorf("R3 supports at most four additional approved extension checks")
	}
	if len(a.ExtensionControls) > 0 {
		if a.PHPExtensionControl {
			return fmt.Errorf("do not combine legacy PHP extension control with extension_controls")
		}
		if a.AcceptMarker == "" || !a.RequireFilenameEcho {
			return fmt.Errorf("extension checks require an acceptance marker and exact filename echo")
		}
	}
	seen := map[string]bool{}
	permitted := map[string]bool{
		"png": true, "jpg": true, "jpeg": true, "gif": true,
		"txt": true, "pdf": true, "invalidext": true,
		"php": true, "phtml": true, "php5": true,
	}
	for _, c := range a.ExtensionControls {
		ext := strings.ToLower(c.Extension)
		if c.Extension != ext || !permitted[ext] || seen[ext] {
			return fmt.Errorf("duplicate or unsupported approved R3 extension")
		}
		seen[ext] = true
		if c.Profile != "inert_png" && c.Profile != "inert_text" {
			return fmt.Errorf("extension control requires harmless inert_png or inert_text profile")
		}
		if c.Expected != "allow" && c.Expected != "reject" && c.Expected != "observe" {
			return fmt.Errorf("extension policy expectation must be allow, reject or observe")
		}
		if len(c.RejectMarker) > 128 || strings.ContainsAny(c.RejectMarker, "\r\n") || (c.RejectMarker != "" && strings.EqualFold(c.RejectMarker, a.AcceptMarker)) {
			return fmt.Errorf("invalid extension rejection marker")
		}
	}
	return nil
}

func (a Approval) executeExtensionControls(result *Result, do func(method, endpoint, contentType, body string) (int, string, error), positiveBaseline string) {
	for _, c := range a.ExtensionControls {
		r := ExtensionResult{Extension: "." + c.Extension, Profile: c.Profile, Expected: c.Expected, Outcome: "inconclusive", Comparison: "not_established"}
		generated, marker, _, err := newProof()
		if err != nil {
			r.Reason = "unable to generate unique harmless upload input"
			result.ExtensionResults = append(result.ExtensionResults, r)
			continue
		}
		filename := strings.TrimSuffix(generated, ".txt") + "." + c.Extension
		r.GeneratedFilename = filename
		content := []byte(marker + "\n")
		fileType := "text/plain"
		if c.Profile == "inert_png" {
			content, err = inertPNG(marker)
			fileType = "image/png"
			if err != nil {
				r.Reason = "unable to generate inert PNG control"
				result.ExtensionResults = append(result.ExtensionResults, r)
				continue
			}
		}
		body, ct, err := uploadBodyTyped(a, filename, content, fileType)
		if err != nil {
			r.Reason = "approved additional form inputs unavailable"
			result.ExtensionResults = append(result.ExtensionResults, r)
			continue
		}
		status, response, err := do(http.MethodPost, a.ActionURL, ct, body)
		r.HTTPStatus = status
		if err != nil {
			r.Reason = "bounded extension request or response failed"
			result.ExtensionResults = append(result.ExtensionResults, r)
			continue
		}
		if status == http.StatusUnauthorized || status == http.StatusForbidden || (status >= 300 && status < 400) {
			r.Outcome = "extension_response_inconclusive"
			r.Comparison = "authentication_inconclusive"
			r.Reason = "authentication denial or redirect; extension policy not assessed; stopping further controls"
			result.ExtensionResults = append(result.ExtensionResults, r)
			break
		}
		accepted, rejected := classifyUploadResponse(response, positiveBaseline, a.AcceptMarker, filename, c.RejectMarker, true)
		accepted = accepted && status >= 200 && status < 300
		rejected = rejected && (status >= 200 && status < 300 || status == http.StatusBadRequest || status == http.StatusUnsupportedMediaType || status == http.StatusUnprocessableEntity)
		switch {
		case accepted && rejected:
			r.Outcome = "extension_response_inconclusive"
			r.Reason = "conflicting acceptance and rejection response markers; policy inconclusive"
		case accepted:
			r.Outcome = "extension_acceptance_observed"
			r.Reason = "approved response acceptance marker and fresh filename echoed; storage, policy and execution impact not established"
		case rejected:
			r.Outcome = "extension_rejection_observed"
			r.Reason = "configured rejection response marker observed; rejection cause and application policy require review"
		default:
			r.Outcome = "extension_response_inconclusive"
			r.Reason = "HTTP response does not prove upload acceptance or extension-specific rejection"
		}
		switch {
		case c.Expected == "reject" && accepted && !rejected:
			r.Comparison = "unexpected_acceptance_review"
			r.Reason += "; conflicts with operator-declared reject expectation; potential policy gap requires independent validation"
		case c.Expected == "reject" && rejected && !accepted:
			r.Comparison = "expected_rejection_observed"
		case c.Expected == "allow" && accepted && !rejected:
			r.Comparison = "expected_acceptance_observed"
		case c.Expected == "allow" && rejected && !accepted:
			r.Comparison = "unexpected_rejection_observed"
		default:
			r.Comparison = "no_policy_conclusion"
		}
		r.Reason += "; generated harmless filename: " + filename
		result.ExtensionResults = append(result.ExtensionResults, r)
	}
}
