package response

import (
	"context"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"mime"
	"strings"
)

func HeaderExists(s contract.Step, v map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	r, e := get(s, v)
	if e != nil {
		return nil, e
	}
	_, present := r.Headers[s.Header]
	// http.Header keys may have noncanonical casing in test fixtures.
	if !present {
		for key := range r.Headers {
			if strings.EqualFold(key, s.Header) {
				present = true
				break
			}
		}
	}
	return validContent(r) && present, nil
}
func ContentTypeIs(s contract.Step, v map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	r, e := get(s, v)
	if e != nil {
		return nil, e
	}
	typ, _, err := mime.ParseMediaType(r.Headers.Get("Content-Type"))
	if err != nil {
		return false, nil
	}
	return validContent(r) && strings.EqualFold(typ, s.Value), nil
}
