package verification

import (
	"context"
	"errors"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"net/url"
	"strings"
)

// The only accepted serialized object is a fixed, property-free lab canary.
// Never generate general object payloads or invoke gadget chains.
const LabObject = `O:16:"VulnoraLabCanary":0:{}`
const LabScalar = `s:4:"safe";`

// PHPDeserializationCanary confirms that the harmless lab class' __wakeup
// marker is emitted for an object, but not for scalar and malformed controls.
// It is not proof of a usable gadget chain, arbitrary PHP object injection,
// or remote code execution.
func PHPDeserializationCanary(s contract.Step, values map[string]any, _ contract.Fetch, ctx context.Context) (any, error) {
	probe, p := values[s.Input].(contract.Response)
	scalar, b := values[s.Baseline].(contract.Response)
	malformed, m := values[s.ReferenceProof].(contract.Response)
	if !p || !b || !m {
		return nil, errors.New("deserialization proof requires object, scalar and malformed responses")
	}
	if s.Parameter != "data" || s.Value != "VULNORA_WAKEUP_LAB_ONLY" || s.DenyMarker != "VULNORA_SAFE_SCALAR" {
		return nil, errors.New("deserialization proof requires fixed harmless lab markers")
	}
	pu, e1 := url.Parse(probe.URL)
	bu, e2 := url.Parse(scalar.URL)
	mu, e3 := url.Parse(malformed.URL)
	if e1 != nil || e2 != nil || e3 != nil {
		return nil, errors.New("invalid deserialization URL")
	}
	if pu.Scheme != bu.Scheme || pu.Host != bu.Host || pu.Path != bu.Path || pu.Scheme != mu.Scheme || pu.Host != mu.Host || pu.Path != mu.Path {
		return nil, errors.New("deserialization controls must use the same endpoint")
	}
	pv, ok1 := uniqueParam(pu, "data")
	bv, ok2 := uniqueParam(bu, "data")
	mv, ok3 := uniqueParam(mu, "data")
	if !ok1 || !ok2 || !ok3 || pv != LabObject || bv != LabScalar || mv != "VULNORA_MALFORMED_CONTROL" {
		return nil, errors.New("deserialization inputs must match fixed benign controls")
	}
	if probe.Method != "GET" || scalar.Method != "GET" || malformed.Method != "GET" {
		return nil, errors.New("GET-only deserialization proof")
	}
	// Only classify negative controls when all three fixed requests completed
	// with the expected statuses and a valid scalar control. Otherwise the
	// result is inconclusive, not evidence that deserialization is safe.
	if probe.Status != 200 || scalar.Status != 200 || malformed.Status != 422 ||
		!strings.Contains(scalar.Body, s.DenyMarker) ||
		strings.Contains(scalar.Body, s.Value) || strings.Contains(malformed.Body, s.Value) ||
		strings.Contains(probe.Body, s.DenyMarker) {
		contract.PublishValidationDiagnostic(ctx, "inconclusive", "fixed deserialization controls returned unexpected status or failed independent marker validation")
		return false, nil
	}
	if strings.Contains(probe.Body, s.Value) {
		contract.PublishValidationDiagnostic(ctx, "confirmed", "fixed harmless object wakeup marker observed; scalar and malformed controls passed; gadget-chain execution not demonstrated")
		return true, nil
	}
	contract.PublishValidationDiagnostic(ctx, "assessed_no_finding", "fixed object, scalar and malformed controls completed; object wakeup marker not observed in this fixture")
	return false, nil
}
