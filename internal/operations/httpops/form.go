package httpops

import (
	"context"
	"errors"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"net/url"
	"strings"
)

// FormEncode parses a bounded static application/x-www-form-urlencoded body,
// then emits a canonical encoded value for http.request.body_input.
func FormEncode(s contract.Step, _ map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	if len(s.Body) == 0 || len(s.Body) > 2048 {
		return nil, errors.New("form must contain 1-2048 bytes")
	}
	vals, err := url.ParseQuery(s.Body)
	if err != nil {
		return nil, err
	}
	if len(vals) == 0 || len(vals) > 32 {
		return nil, errors.New("form must contain 1-32 fields")
	}
	for k, v := range vals {
		if strings.TrimSpace(k) == "" || len(k) > 128 || len(v) > 10 {
			return nil, errors.New("invalid form field")
		}
	}
	return vals.Encode(), nil
}
