package contract

import (
	"context"
	"time"
)

type MutillidaeUploadSettings struct {
	Target, Cookie     string
	Timeout            time.Duration
	Authorized, Active bool
}
type MutillidaeUploadDiagnostic struct {
	Requests                   int
	Positive, Negative, Reason, SecurityLevel string
	PositiveSignals, NegativeSignals string // classification-only metadata; never raw response bytes
}
type mutUploadKey struct{}
type mutUploadSinkKey struct{}

func WithMutillidaeUploadSettings(ctx context.Context, s MutillidaeUploadSettings) context.Context {
	return context.WithValue(ctx, mutUploadKey{}, s)
}
func MutillidaeUploadSettingsFrom(ctx context.Context) (MutillidaeUploadSettings, bool) {
	s, ok := ctx.Value(mutUploadKey{}).(MutillidaeUploadSettings)
	return s, ok
}
func WithMutillidaeUploadSink(ctx context.Context, fn func(MutillidaeUploadDiagnostic)) context.Context {
	return context.WithValue(ctx, mutUploadSinkKey{}, fn)
}
func PublishMutillidaeUploadDiagnostic(ctx context.Context, d MutillidaeUploadDiagnostic) {
	if fn, ok := ctx.Value(mutUploadSinkKey{}).(func(MutillidaeUploadDiagnostic)); ok && fn != nil {
		fn(d)
	}
}
