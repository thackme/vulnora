package httpops

import (
	"context"
	"errors"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"net/url"
	"strings"
)

// FormFieldReplace preserves the remaining approved form fields while replacing
// exactly one existing field in a bounded form-encoded body.
func FormFieldReplace(s contract.Step, values map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	source, ok := values[s.Input].(string)
	if !ok || len(source) == 0 || len(source) > 2048 {
		return nil, errors.New("form field mutation requires encoded form input")
	}
	if strings.TrimSpace(s.Parameter) == "" || len(s.Parameter) > 128 || len(s.Value) == 0 || len(s.Value) > 128 || strings.ContainsAny(s.Value, "\r\n") {
		return nil, errors.New("invalid form mutation field or value")
	}
	parsed, err := url.ParseQuery(source)
	if err != nil {
		return nil, err
	}
	if len(parsed) == 0 || len(parsed) > 32 {
		return nil, errors.New("form field count out of bounds")
	}
	existing, ok := parsed[s.Parameter]
	if !ok || len(existing) != 1 {
		return nil, errors.New("field must occur exactly once in approved form")
	}
	parsed.Set(s.Parameter, s.Value)
	output := parsed.Encode()
	if len(output) > 2048 {
		return nil, errors.New("mutated form too large")
	}
	return output, nil
}
