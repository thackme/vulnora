package verification

import (
	"context"
	"errors"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"net/url"
	"regexp"
	"strings"
)

var magicNumericString = regexp.MustCompile(`^0[eE][0-9]{6,24}$`)

// PHPLooseComparison verifies a lab-controlled, non-secret numeric-string
// equivalence against a known reference and an independently denied control.
// Its result cannot establish a bypass on a site with unknown expected credentials.
func PHPLooseComparison(s contract.Step, values map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	probe, ok1 := values[s.Input].(contract.Response)
	denied, ok2 := values[s.Baseline].(contract.Response)
	expected, ok3 := values[s.ReferenceProof].(contract.Response)
	if !ok1 || !ok2 || !ok3 {
		return nil, errors.New("PHP comparison proof requires probe, denied control and exact reference responses")
	}
	if s.Parameter == "" || len(s.Value) < 12 || !strings.HasPrefix(s.Value, "VULNORA_") || s.DenyMarker == "" {
		return nil, errors.New("explicit parameter and distinct allow/deny markers required")
	}
	if s.Value == s.DenyMarker {
		return nil, errors.New("allow and deny markers must differ")
	}
	a, e1 := url.Parse(probe.URL)
	b, e2 := url.Parse(denied.URL)
	c, e3 := url.Parse(expected.URL)
	if e1 != nil || e2 != nil || e3 != nil {
		return nil, errors.New("invalid comparison URL")
	}
	if a.Scheme != c.Scheme || a.Host != c.Host || a.Path != c.Path || a.Scheme != b.Scheme || a.Host != b.Host || a.Path != b.Path {
		return nil, errors.New("comparison requests must target the same resource")
	}
	pv, pOK := uniqueParam(a, s.Parameter)
	bv, bOK := uniqueParam(b, s.Parameter)
	ev, eOK := uniqueParam(c, s.Parameter)
	if !pOK || !bOK || !eOK || pv == ev || pv == bv || bv == ev || !magicNumericString.MatchString(pv) || !magicNumericString.MatchString(ev) {
		return nil, errors.New("controlled distinct 0e numeric strings and denial control required")
	}
	if probe.Method != "GET" || denied.Method != "GET" || expected.Method != "GET" {
		return nil, errors.New("only safe GET comparison proof supported")
	}
	// Known 0e numeric strings satisfy numeric equality in PHP loose comparison.
	// The exact-reference and denied-control responses anchor the local policy.
	return probe.Status == 200 && expected.Status == 200 && denied.Status == 403 && strings.Contains(probe.Body, s.Value) && strings.Contains(expected.Body, s.Value) && !strings.Contains(probe.Body, s.DenyMarker) && !strings.Contains(expected.Body, s.DenyMarker) && strings.Contains(denied.Body, s.DenyMarker) && !strings.Contains(denied.Body, s.Value), nil
}
func uniqueParam(u *url.URL, name string) (string, bool) {
	v, ok := u.Query()[name]
	if !ok || len(v) != 1 {
		return "", false
	}
	return v[0], true
}
