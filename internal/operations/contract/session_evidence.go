package contract

import "context"

// SessionEvidence contains only the outcome of the scanner's approved,
// cookie-versus-anonymous protected-resource verification. Never store cookies,
// marker values, or response bodies in this context.
type SessionEvidence struct{ Verified bool }
type sessionEvidenceKey struct{}

func WithSessionEvidence(ctx context.Context, evidence SessionEvidence) context.Context {
	return context.WithValue(ctx, sessionEvidenceKey{}, evidence)
}
func SessionEvidenceFrom(ctx context.Context) (SessionEvidence, bool) {
	e, ok := ctx.Value(sessionEvidenceKey{}).(SessionEvidence)
	return e, ok
}
