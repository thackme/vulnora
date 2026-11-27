// Package advisoryops provides read-only advisory correlation to declarative workflows.
package advisoryops

import (
	"context"
	"errors"
	"fmt"
	"github.com/YOUR_USERNAME/php-assessment/internal/advisory"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
)

type assessmentKey struct{}

// WithAssessments passes only sanitized, previously calculated applicability evidence.
// No network activity, credentials or executable vulnerability payloads are involved.
func WithAssessments(ctx context.Context, assessments []advisory.Assessment) context.Context {
	copyOf := append([]advisory.Assessment(nil), assessments...)
	return context.WithValue(ctx, assessmentKey{}, copyOf)
}

func Register(reg contract.Registry) {
	reg["advisory.upstream_affected"] = UpstreamAffected
}

// UpstreamAffected is a conservative applicability observation, never an
// exploitation confirmation. It matches only a known CVE's upstream version range.
func UpstreamAffected(step contract.Step, _ map[string]any, _ contract.Fetch, ctx context.Context) (any, error) {
	assessments, ok := ctx.Value(assessmentKey{}).([]advisory.Assessment)
	if !ok {
		return nil, errors.New("advisory assessment context unavailable")
	}
	for _, a := range assessments {
		if a.ID != step.Value {
			continue
		}
		return a.VersionStatus == "upstream_affected_range" && a.ExposureStatus == "potential", nil
	}
	return nil, fmt.Errorf("advisory %s not in loaded database", step.Value)
}
