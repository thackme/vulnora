package response

import (
	"context"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"strings"
)

func validContent(r contract.Response) bool { return r.Status >= 200 && r.Status < 400 }
func HeaderContains(s contract.Step, v map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	r, e := get(s, v)
	if e != nil {
		return nil, e
	}
	return validContent(r) && strings.Contains(strings.ToLower(r.Headers.Get(s.Header)), strings.ToLower(s.Value)), nil
}
func BodyContains(s contract.Step, v map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	r, e := get(s, v)
	if e != nil {
		return nil, e
	}
	return validContent(r) && strings.Contains(strings.ToLower(r.Body), strings.ToLower(s.Value)), nil
}
func BodyNotContains(s contract.Step, v map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	r, e := get(s, v)
	if e != nil {
		return nil, e
	}
	return validContent(r) && !strings.Contains(strings.ToLower(r.Body), strings.ToLower(s.Value)), nil
}
