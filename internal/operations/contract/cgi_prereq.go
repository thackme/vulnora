package contract

import (
	"context"
	"time"
)

// CGIPrereqSettings contains only a separately authorized exact CGI endpoint.
type CGIPrereqSettings struct {
	URL     string
	Timeout time.Duration
}
type CGIPrereqDiagnostic struct {
	Requests   int
	HTTPStatus int
	Outcome    string
	Reason     string
}
type cgiPrereqKey struct{}
type cgiPrereqSinkKey struct{}

func WithCGIPrereqSettings(ctx context.Context, v CGIPrereqSettings) context.Context {
	return context.WithValue(ctx, cgiPrereqKey{}, v)
}
func CGIPrereqSettingsFrom(ctx context.Context) (CGIPrereqSettings, bool) {
	v, ok := ctx.Value(cgiPrereqKey{}).(CGIPrereqSettings)
	return v, ok
}
func WithCGIPrereqSink(ctx context.Context, sink func(CGIPrereqDiagnostic)) context.Context {
	return context.WithValue(ctx, cgiPrereqSinkKey{}, sink)
}
func PublishCGIPrereq(ctx context.Context, d CGIPrereqDiagnostic) {
	if sink, ok := ctx.Value(cgiPrereqSinkKey{}).(func(CGIPrereqDiagnostic)); ok {
		sink(d)
	}
}
