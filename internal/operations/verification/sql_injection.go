package verification

import (
	"context"
	"errors"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"net/url"
	"regexp"
	"strings"
)

// PHPSQLBooleanProof checks fixed, bounded, read-only inputs against a lab-owned
// SQLite row. A match proves only differential query manipulation in this fixture,
// not access to arbitrary records or an arbitrary SQL injection primitive.
func PHPSQLBooleanProof(s contract.Step, values map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	truth, a := values[s.Input].(contract.Response)
	falsity, b := values[s.Baseline].(contract.Response)
	reference, c := values[s.ReferenceProof].(contract.Response)
	absent, d := values[s.TestedProof].(contract.Response)
	if !a || !b || !c || !d {
		return nil, errors.New("SQL proof needs true, false, reference and missing-row responses")
	}
	identifier := regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_]{0,31}$`)
	marker := regexp.MustCompile(`^VULNORA_[A-Z0-9_]{3,72}$`)
	numeric := regexp.MustCompile(`^[0-9]{1,8}$`)
	if !identifier.MatchString(s.Parameter) || !marker.MatchString(s.Value) || !marker.MatchString(s.DenyMarker) || s.Value == s.DenyMarker {
		return nil, errors.New("SQL proof requires approved identifier and laboratory markers")
	}
	refURL, refErr := url.Parse(reference.URL)
	missingURL, missingErr := url.Parse(absent.URL)
	if refErr != nil || missingErr != nil {
		return nil, errors.New("invalid SQL control URLs")
	}
	ref, refOK := uniqueParam(refURL, s.Parameter)
	missing, missOK := uniqueParam(missingURL, s.Parameter)
	if !refOK || !missOK || !numeric.MatchString(ref) || !numeric.MatchString(missing) || ref == missing {
		return nil, errors.New("SQL proof requires distinct bounded numeric controls")
	}
	requests := []struct {
		r     contract.Response
		value string
	}{
		{truth, ref + " AND 1=1"}, {falsity, ref + " AND 1=2"}, {reference, ref}, {absent, missing},
	}
	var origin *url.URL
	for i, entry := range requests {
		u, err := url.Parse(entry.r.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || entry.r.Method != "GET" {
			return nil, errors.New("invalid SQL lab GET response")
		}
		if val, ok := uniqueParam(u, s.Parameter); !ok || val != entry.value {
			return nil, errors.New("SQL input must match one fixed boolean control")
		}
		if i == 0 {
			origin = u
		} else if u.Scheme != origin.Scheme || u.Host != origin.Host || u.Path != origin.Path {
			return nil, errors.New("SQL comparisons must target the same endpoint")
		}
		if entry.r.Status != 200 {
			return false, nil
		}
	}
	hasRow := func(r contract.Response) bool { return strings.TrimSpace(r.Body) == s.Value }
	noRow := func(r contract.Response) bool { return strings.TrimSpace(r.Body) == s.DenyMarker }
	return hasRow(truth) && hasRow(reference) && noRow(falsity) && noRow(absent), nil
}
