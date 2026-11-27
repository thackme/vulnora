package response

import (
	"context"
	"fmt"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
)

// AuthTransition observes a denial-to-success HTTP status change. It cannot
// establish identity, authorization, or a privilege boundary by itself.
func AuthTransition(s contract.Step, values map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	probe, err := get(s, values)
	if err != nil {
		return nil, err
	}
	baseline, ok := values[s.Baseline].(contract.Response)
	if !ok {
		return nil, fmt.Errorf("%s is not a baseline response", s.Baseline)
	}
	denied := baseline.Status == 401 || baseline.Status == 403
	success := probe.Status >= 200 && probe.Status < 300
	return denied && success, nil
}
