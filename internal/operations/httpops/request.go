package httpops

import (
	"context"
	"fmt"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
)

// Request executes an explicitly declared scoped HTTP GET/POST; its transport is injected by the scanner.
func Request(s contract.Step, values map[string]any, _ contract.Fetch, ctx context.Context) (any, error) {
	target := s.Path
	if s.Input != "" {
		switch v := values[s.Input].(type) {
		case string:
			target = v
		case contract.Response:
			target = v.URL
		default:
			return nil, fmt.Errorf("%s does not contain a URL", s.Input)
		}
	}
	body := s.Body
	if s.BodyInput != "" {
		encoded, ok := values[s.BodyInput].(string)
		if !ok {
			return nil, fmt.Errorf("body_input %q is not encoded form data", s.BodyInput)
		}
		body = encoded
	}
	fn, err := contract.RequestFetcher(ctx)
	if err != nil {
		return nil, err
	}
	return fn(ctx, contract.Request{Method: s.Method, URL: target, Header: s.Header, HeaderValue: s.Value, Body: body, AuthContext: s.AuthContext})
}
