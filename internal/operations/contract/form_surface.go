package contract

import "context"

// FormSurface contains only non-secret discovery metadata. No values, cookies,
// form bodies or authentication material may be placed in this structure.
type FormSurface struct {
	Method   string
	Enctype  string
	Controls []FormSurfaceControl
}
type FormSurfaceControl struct {
	Name string
	Type string
	Role string
}
type formSurfaceKey struct{}

func WithFormSurface(ctx context.Context, f FormSurface) context.Context {
	return context.WithValue(ctx, formSurfaceKey{}, f)
}
func FormSurfaceFrom(ctx context.Context) (FormSurface, bool) {
	f, ok := ctx.Value(formSurfaceKey{}).(FormSurface)
	return f, ok
}
