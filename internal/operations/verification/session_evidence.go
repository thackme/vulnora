package verification

import (
	"context"
	"errors"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
)

// SessionEvidence is a zero-request read-only correlation operator.
// It never treats a supplied cookie or a login page as proof of authentication.
func SessionEvidence(step contract.Step, _ map[string]any, _ contract.Fetch, ctx context.Context) (any, error) {
	if step.Value != "cookie_dependent_access" {
		return nil, errors.New("unsupported session evidence criterion")
	}
	evidence, ok := contract.SessionEvidenceFrom(ctx)
	if !ok {
		return nil, errors.New("verified session evidence unavailable")
	}
	return evidence.Verified, nil
}
