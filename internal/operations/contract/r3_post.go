package contract

import "context"

// R3UploadSettings approves a single loopback multipart form and non-secret response markers.
type R3UploadSettings struct {
	URL, Parameter, AcceptMarker, RejectMarker, RetrievalURL, RetrievalMarker string
	PHPExtensionControl                                                       bool
}
type r3UploadKey struct{}

func WithR3UploadSettings(ctx context.Context, s R3UploadSettings) context.Context {
	return context.WithValue(ctx, r3UploadKey{}, s)
}
func R3UploadSettingsFrom(ctx context.Context) (R3UploadSettings, bool) {
	s, ok := ctx.Value(r3UploadKey{}).(R3UploadSettings)
	return s, ok
}
