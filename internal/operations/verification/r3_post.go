package verification

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"mime/multipart"
	"strings"
)

// R3GenericUploadControls verifies bounded *policy behavior*, not file execution.
// Both uploads are fixed inert text; the rejected control is not executable code.
func R3GenericUploadControls(_ contract.Step, _ map[string]any, _ contract.Fetch, ctx context.Context) (any, error) {
	settings, ok := contract.R3UploadSettingsFrom(ctx)
	if !ok || settings.URL == "" || settings.Parameter == "" || settings.AcceptMarker == "" || settings.RejectMarker == "" {
		return nil, errors.New("R3 approved upload form/markers missing")
	}
	fetch, err := contract.RequestFetcher(ctx)
	if err != nil {
		return nil, err
	}
	cases := []struct{ name, contents string }{
		{"vulnora-r3-allowed.txt", "VULNORA_R3_INERT_ALLOWED\n"},
		{"vulnora-r3-disallowed.invalid", "VULNORA_R3_INERT_DISALLOWED\n"},
	}
	if settings.PHPExtensionControl {
		cases = append(cases, struct{ name, contents string }{"vulnora-r3-denied.php", "VULNORA_R3_INERT_PHP_EXTENSION_TEST\n"})
	}
	if settings.RetrievalURL != "" {
		// Establish absence before upload; stale fixture content is not proof.
		baseline, err := fetch(ctx, contract.Request{Method: "GET", URL: settings.RetrievalURL, Purpose: "r3_lab_upload_baseline_control"})
		if err != nil {
			contract.PublishValidationDiagnostic(ctx, "inconclusive", "pre-upload retrieval baseline GET failed; verify the approved loopback PHP server is running")
			return false, nil
		}
		if baseline.Status != 404 || strings.Contains(baseline.Body, settings.RetrievalMarker) {
			if baseline.Status == 200 && strings.Contains(baseline.Body, settings.RetrievalMarker) {
				contract.PublishValidationDiagnostic(ctx, "inconclusive", "pre-upload retrieval marker already exists (HTTP 200); reset the actual served disposable lab before scanning")
			} else {
				contract.PublishValidationDiagnostic(ctx, "inconclusive", fmt.Sprintf("pre-upload retrieval baseline returned HTTP %d, expected HTTP 404; verify the port 8080 server and document root", baseline.Status))
			}
			return false, nil
		}
	}
	statuses := make([]int, 0, len(cases))
	bodies := make([]string, 0, len(cases))
	for _, c := range cases {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		part, err := mw.CreateFormFile(settings.Parameter, c.name)
		if err != nil {
			return nil, err
		}
		if _, err := part.Write([]byte(c.contents)); err != nil {
			return nil, err
		}
		if err := mw.Close(); err != nil {
			return nil, err
		}
		response, err := fetch(ctx, contract.Request{Method: "POST", URL: settings.URL, Header: "Content-Type", HeaderValue: mw.FormDataContentType(), Body: buf.String(), Purpose: "r3_lab_upload_policy_control"})
		if err != nil {
			contract.PublishValidationDiagnostic(ctx, "inconclusive", "approved inert upload control transport failed")
			return false, nil
		}
		statuses = append(statuses, response.Status)
		bodies = append(bodies, response.Body)
	}
	accepted := statuses[0] == 200 && strings.Contains(bodies[0], settings.AcceptMarker) && !strings.Contains(bodies[0], settings.RejectMarker)
	rejected := statuses[1] == 415 && strings.Contains(bodies[1], settings.RejectMarker) && !strings.Contains(bodies[1], settings.AcceptMarker)
	if settings.PHPExtensionControl {
		rejected = rejected && statuses[2] == 415 && strings.Contains(bodies[2], settings.RejectMarker) && !strings.Contains(bodies[2], settings.AcceptMarker)
	}
	if !accepted || !rejected {
		contract.PublishValidationDiagnostic(ctx, "inconclusive", "allowed/rejected inert upload controls did not produce independently approved policy responses; no vulnerability conclusion")
		return false, nil
	}
	if settings.RetrievalURL != "" {
		// The approved read-only retrieval endpoint is never inferred from the
		// upload response. It must be explicitly approved and exact-matched by
		// the scanner's guarded request transport.
		retrieved, err := fetch(ctx, contract.Request{Method: "GET", URL: settings.RetrievalURL, Purpose: "r3_lab_upload_retrieval_control"})
		if err != nil {
			contract.PublishValidationDiagnostic(ctx, "inconclusive", "approved inert upload retrieval request failed; storage/retrieval not established")
			return false, nil
		}
		if retrieved.Status != 200 || !strings.Contains(retrieved.Body, settings.RetrievalMarker) {
			contract.PublishValidationDiagnostic(ctx, "retrieval_not_observed", "upload policy controls passed, but the approved inert retrieval marker was absent; no execution or exploitability established")
			return false, nil
		}
		if settings.PHPExtensionControl {
			contract.PublishValidationDiagnostic(ctx, "retrieval_and_php_extension_denied", "inert file retrieval observed and harmless plain-text .php extension upload rejected; server-side execution and exploitability not tested")
			return true, nil
		}
		contract.PublishValidationDiagnostic(ctx, "retrieval_observed", "allowed inert file was retrievable through the separately approved read-only endpoint; server-side file execution and exploitability not assessed")
		return true, nil
	}
	if settings.PHPExtensionControl {
		contract.PublishValidationDiagnostic(ctx, "php_extension_denied", "harmless plain-text .php extension upload rejected; no server-side execution or exploitability tested")
		return true, nil
	}
	contract.PublishValidationDiagnostic(ctx, "policy_controls_observed", "inert text upload accepted and inert disallowed-extension upload rejected; storage, retrieval and exploitability not assessed; clean up test files")
	return true, nil
}
