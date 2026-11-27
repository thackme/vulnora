package verification

import (
	"context"
	"errors"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"net/url"
	"strings"
)

// PHPSerializedPOSTControls performs only three fixed, inert PHP input controls
// against a separately approved local laboratory form. A wakeup marker shows
// controlled object processing, NEVER gadget-chain execution or RCE.
func PHPSerializedPOSTControls(step contract.Step, _ map[string]any, _ contract.Fetch, ctx context.Context) (any, error) {
	settings, ok := contract.R4PostSettingsFrom(ctx)
	if !ok || settings.URL == "" || settings.Parameter == "" || settings.ObjectMarker == "" || settings.ScalarMarker == "" {
		return nil, errors.New("R4 approved form/markers missing")
	}
	fetch, err := contract.RequestFetcher(ctx)
	if err != nil {
		return nil, err
	}
	controls := []string{LabObject, LabScalar, "VULNORA_MALFORMED_CONTROL"}
	responses := make([]contract.Response, 0, 3)
	for _, v := range controls {
		body := url.Values{settings.Parameter: []string{v}}.Encode()
		r, e := fetch(ctx, contract.Request{Method: "POST", URL: settings.URL, Header: "Content-Type", HeaderValue: "application/x-www-form-urlencoded", Body: body, Purpose: "r4_lab_serialized_control"})
		if e != nil {
			contract.PublishValidationDiagnostic(ctx, "inconclusive", "approved R4 control request failed")
			return false, nil
		}
		responses = append(responses, r)
	}
	object, scalar, malformed := responses[0], responses[1], responses[2]
	if object.Status != 200 || scalar.Status != 200 || malformed.Status != 422 || !strings.Contains(scalar.Body, settings.ScalarMarker) || strings.Contains(scalar.Body, settings.ObjectMarker) || strings.Contains(malformed.Body, settings.ObjectMarker) || strings.Contains(object.Body, settings.ScalarMarker) {
		contract.PublishValidationDiagnostic(ctx, "inconclusive", "object/scalar/malformed responses failed independently validated R4 controls")
		return false, nil
	}
	if strings.Contains(object.Body, settings.ObjectMarker) {
		contract.PublishValidationDiagnostic(ctx, "observed", "fixed inert object wakeup marker observed with scalar/malformed controls; gadget chain and exploitability not established")
		return true, nil
	}
	contract.PublishValidationDiagnostic(ctx, "not_observed", "fixed inert object/scalar/malformed controls passed; wakeup marker not observed")
	return false, nil
}
