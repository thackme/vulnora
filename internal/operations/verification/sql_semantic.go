package verification

import (
	"context"
	"errors"
	"github.com/YOUR_USERNAME/php-assessment/internal/authdiscovery"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"net/url"
	"strings"
)

// SQLSemanticControls evaluates four pre-fetched, same-endpoint GET responses.
// It sends no requests and does not claim database access or SQL injection.
func SQLSemanticControls(s contract.Step, values map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	names := []string{s.ReferenceProof, s.Input, s.Baseline, s.TestedProof} // known, true, false, absent
	bodies := make([]string, 0, 4)
	var origin string
	params := make([]string, 0, 4)
	for _, name := range names {
		r, ok := values[name].(contract.Response)
		if !ok {
			return nil, errors.New("semantic SQL verification requires four response objects")
		}
		if r.Status != 200 || !strings.EqualFold(r.Method, "GET") || len(r.Body) > 1024*1024 {
			return nil, errors.New("semantic SQL verification requires bounded successful GET responses")
		}
		u, err := url.Parse(r.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.Host == "" {
			return nil, errors.New("invalid semantic SQL response URL")
		}
		identity := u.Scheme + "://" + u.Host + u.EscapedPath()
		if origin != "" && origin != identity {
			return nil, errors.New("semantic SQL controls must use the same endpoint")
		}
		origin = identity
		v := u.Query()[s.Parameter]
		if len(v) != 1 || strings.TrimSpace(v[0]) == "" {
			return nil, errors.New("semantic SQL controls need exactly one approved parameter value")
		}
		params = append(params, v[0])
		if strings.Contains(strings.ToLower(r.Body), "<title>login") || strings.Contains(strings.ToLower(r.Body), "name=\"password\"") {
			return nil, errors.New("possible authentication page during semantic SQL verification")
		}
		bodies = append(bodies, r.Body)
	}
	for i := 0; i < len(params); i++ {
		for j := i + 1; j < len(params); j++ {
			if params[i] == params[j] {
				return nil, errors.New("semantic SQL controls must use four distinct parameter values")
			}
		}
	}
	evidence, err := authdiscovery.EvaluateSemanticRecords(bodies, s.Value)
	if err != nil {
		return nil, err
	}
	return contract.SemanticSQLProof{Observed: evidence.ControlRelationshipVerified, Counts: evidence.RecordCounts, Digests: evidence.RecordDigests, Reason: evidence.Explanation}, nil
}
