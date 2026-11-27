package contract

import "context"

// R4PostSettings describes a separately approved, exact loopback form.
// No secrets or raw response bodies are exported to scanner reports.
type R4PostSettings struct {
	URL, Parameter, ObjectMarker, ScalarMarker string
}
type r4PostKey struct{}

func WithR4PostSettings(ctx context.Context, s R4PostSettings) context.Context {
	return context.WithValue(ctx, r4PostKey{}, s)
}
func R4PostSettingsFrom(ctx context.Context) (R4PostSettings, bool) {
	s, ok := ctx.Value(r4PostKey{}).(R4PostSettings)
	return s, ok
}
