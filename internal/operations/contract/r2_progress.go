package contract

import (
	"context"
	"time"
)

// R2ProgressSettings is exclusively supplied by scanner authorization checks.
type R2ProgressSettings struct {
	URL      string
	Timeout  time.Duration
	Approved bool
}

// R2ProgressDiagnostic contains no session IDs, payloads, cookies or response bytes.
type R2ProgressDiagnostic struct {
	Requests   int
	HTTPStatus int
	Outcome    string
	Reason     string
}
type r2ProgressKey struct{}
type r2ProgressSinkKey struct{}

func WithR2ProgressSettings(ctx context.Context, settings R2ProgressSettings) context.Context {
	return context.WithValue(ctx, r2ProgressKey{}, settings)
}
func R2ProgressSettingsFrom(ctx context.Context) (R2ProgressSettings, bool) {
	v, ok := ctx.Value(r2ProgressKey{}).(R2ProgressSettings)
	return v, ok
}
func WithR2ProgressSink(ctx context.Context, sink func(R2ProgressDiagnostic)) context.Context {
	return context.WithValue(ctx, r2ProgressSinkKey{}, sink)
}
func PublishR2Progress(ctx context.Context, diagnostic R2ProgressDiagnostic) {
	if sink, ok := ctx.Value(r2ProgressSinkKey{}).(func(R2ProgressDiagnostic)); ok && sink != nil {
		sink(diagnostic)
	}
}
