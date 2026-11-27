package contract

import (
	"context"
	"time"
)

// DVWACommandSettings is provided only by the scanner after an explicit,
// bounded authorization check. The operator never accepts an arbitrary URL
// from a workflow definition.
type DVWACommandSettings struct {
	Target     string
	CookieEnv  string
	Active     bool
	Authorized bool
	Timeout    time.Duration
}

type DVWACommandDiagnostic struct {
	Requests       int
	Outcome        string
	Reason         string
	Exploitability string
}

type dvwaCommandSettingsKey struct{}
type dvwaCommandSinkKey struct{}

func WithDVWACommandSettings(ctx context.Context, s DVWACommandSettings) context.Context {
	return context.WithValue(ctx, dvwaCommandSettingsKey{}, s)
}
func DVWACommandSettingsFrom(ctx context.Context) (DVWACommandSettings, bool) {
	s, ok := ctx.Value(dvwaCommandSettingsKey{}).(DVWACommandSettings)
	return s, ok
}
func WithDVWACommandSink(ctx context.Context, fn func(DVWACommandDiagnostic)) context.Context {
	return context.WithValue(ctx, dvwaCommandSinkKey{}, fn)
}
func PublishDVWACommandDiagnostic(ctx context.Context, d DVWACommandDiagnostic) {
	if fn, ok := ctx.Value(dvwaCommandSinkKey{}).(func(DVWACommandDiagnostic)); ok && fn != nil {
		fn(d)
	}
}
