package contract

import "context"

// CVEMarkerSettings are supplied by the scanner only after explicit authorization,
// scope validation and request-budget checks. Workflow files cannot set these.
type CVEMarkerSettings struct {
	URL      string
	Approved bool
}

type cveMarkerSettingsKey struct{}

func WithCVEMarkerSettings(ctx context.Context, settings CVEMarkerSettings) context.Context {
	return context.WithValue(ctx, cveMarkerSettingsKey{}, settings)
}

func CVEMarkerSettingsFrom(ctx context.Context) (CVEMarkerSettings, bool) {
	settings, ok := ctx.Value(cveMarkerSettingsKey{}).(CVEMarkerSettings)
	return settings, ok
}
