package r3application

import (
    "fmt"
    "net/http"
    "strings"
)

// BypassControl tests a fixed filename or MIME transformation with inert bytes.
// It never sends a PHP program, executable payload, filesystem path, or redirect URL.
// Expected is a declared policy expectation, not proof of server policy.
type BypassControl struct {
    Technique string `json:"technique"`
    Expected string `json:"expected"`
    RejectMarker string `json:"reject_marker,omitempty"`
}

// The names deliberately contain no paths, special HTTP separators, null bytes,
// Apache configuration filenames, or executable content. Each case changes an
// upload filename/metadata rule but not the HTTP upload target.
var approvedBypassTechniques = map[string]bool {
    "mixed_case_script": true,
    "double_extension": true,
    "trailing_dot": true,
    "mime_spoof": true,
    "signature_mismatch": true,
}

func (a Approval) validateBypassControls() error {
    if len(a.BypassControls) > 5 {
        return fmt.Errorf("R3 supports at most five separately approved inert bypass controls")
    }
    if len(a.BypassControls) == 0 {return nil}
    if !a.RequireFilenameEcho || a.AcceptMarker == "" {
        return fmt.Errorf("R3 bypass controls require a response acceptance marker and exact filename echo")
    }
    seen := map[string]bool{}
    for _, c := range a.BypassControls {
        if !approvedBypassTechniques[c.Technique] || seen[c.Technique] {
            return fmt.Errorf("unsupported or duplicate R3 bypass technique")
        }
        seen[c.Technique] = true
        if c.Expected != "allow" && c.Expected != "reject" && c.Expected != "observe" {
            return fmt.Errorf("R3 bypass policy expectation must be allow, reject or observe")
        }
        if len(c.RejectMarker)>128 || strings.ContainsAny(c.RejectMarker,"\r\n") || (c.RejectMarker!="" && strings.EqualFold(c.RejectMarker,a.AcceptMarker)) {
            return fmt.Errorf("invalid R3 bypass rejection marker")
        }
    }
    return nil
}

func bypassInput(technique, name, marker string) (filename, fileType string, content []byte, err error) {
    content, err = inertPNG(marker)
    if err != nil {return}
    fileType = "image/png"
    stem := strings.TrimSuffix(name,".txt")
    switch technique {
    case "mixed_case_script": filename = stem + ".PhP"
    case "double_extension": filename = stem + ".php.png"
    case "trailing_dot": filename = stem + ".php."
    case "mime_spoof":
        filename = stem + ".php"
        fileType = "image/jpeg" // PNG bytes, deliberately mismatched claimed MIME
    case "signature_mismatch":
        filename = stem + ".png"
        content = []byte("VULNORA_R3_INERT_TEXT_" + marker + "\n")
        // Filename and MIME say PNG, but harmless content is plain text.
    default:
        err = fmt.Errorf("unsupported R3 bypass control")
    }
    return
}

// The existing v6 ExtensionResult is reused so scanner accounting, assessment
// rows, and potential-review logic have a single consistent evidence pipeline.
func (a Approval) executeBypassControls(result *Result, do func(method, endpoint, contentType, body string) (int, string, error), positiveBaseline string) {
    for _, c := range a.BypassControls {
        r := ExtensionResult{Extension: c.Technique, Profile: "inert_upload", Expected: c.Expected, Outcome: "bypass_response_inconclusive", Comparison: "not_established"}
        generated, marker, _, err := newProof()
        if err != nil {
            r.Reason = "could not generate a fresh harmless upload proof"
            result.ExtensionResults = append(result.ExtensionResults, r)
            continue
        }
        filename, fileType, contents, err := bypassInput(c.Technique, generated, marker)
		r.GeneratedFilename = filename
        if err != nil {
            r.Reason = "unable to build approved inert bypass control"
            result.ExtensionResults = append(result.ExtensionResults, r)
            continue
        }
        body, ct, err := uploadBodyTyped(a,filename,contents,fileType)
        if err != nil {
            r.Reason = "approved multipart input unavailable"
            result.ExtensionResults = append(result.ExtensionResults, r)
            continue
        }
        status, response, err := do(http.MethodPost, a.ActionURL, ct, body)
        r.HTTPStatus = status
        if err != nil {
            r.Reason = "bounded upload request or response failed"
            result.ExtensionResults = append(result.ExtensionResults,r)
            // No further requests after a transport failure.
            break
        }
        // A login redirect/denial does not verify an extension policy. Stop
        // rather than sending additional files against an expired session.
        if status==http.StatusUnauthorized || status==http.StatusForbidden || (status>=300 && status<400) {
            r.Reason = "authentication denial or redirect; upload policy not assessed"
            r.Comparison = "authentication_inconclusive"
            result.ExtensionResults = append(result.ExtensionResults,r)
            break
        }
        accepted, rejected := classifyUploadResponse(response, positiveBaseline, a.AcceptMarker, filename, c.RejectMarker, true)
		accepted = accepted && status >= 200 && status < 300
		rejected = rejected && (status >= 200 && status < 300 || status == http.StatusBadRequest || status == http.StatusUnsupportedMediaType || status == http.StatusUnprocessableEntity)
        switch {
        case accepted && rejected:
            r.Reason = "conflicting acceptance and rejection markers; storage unverified"
        case accepted:
            r.Outcome = "bypass_acceptance_observed"
            r.Reason = "accepted marker and unique filename echoed; storage, normalization, execution and security impact remain unverified"
        case rejected:
            r.Outcome = "bypass_rejection_observed"
            r.Reason = "configured rejection marker observed; no independently verified server-side storage result"
        default:
            r.Reason = "response does not independently establish acceptance or rejection"
        }
        if accepted && !rejected && c.Expected=="reject" {
            r.Comparison = "unexpected_acceptance_review"
            r.Reason += "; conflicts with operator-declared policy; independent verification needed"
        } else if rejected && !accepted && c.Expected=="reject" {
            r.Comparison = "expected_rejection_observed"
        } else if accepted && !rejected && c.Expected=="allow" {
            r.Comparison = "expected_acceptance_observed"
        } else if rejected && !accepted && c.Expected=="allow" {
            r.Comparison = "unexpected_rejection_observed"
        } else {
            r.Comparison = "no_policy_conclusion"
        }
        if accepted && !rejected && a.RetrievalURLTemplate != "" {
            retrievalURL := strings.Replace(a.RetrievalURLTemplate, "{filename}", filename, 1)
            code, received, err := do(http.MethodGet, retrievalURL, "", "")
            r.RetrievalStatus = code
            if err == nil && code == http.StatusOK && received == string(contents) {
                r.RetrievalVerified = true
                r.Reason += "; exact harmless bytes retrieved from separately approved URL; execution and policy violation not proven"
            } else {
                r.Reason += "; separately approved retrieval did not establish stored content"
            }
        }
		r.Reason += "; generated harmless filename: " + filename
        result.ExtensionResults = append(result.ExtensionResults,r)
    }
}
