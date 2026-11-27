package httpops

import (
	"context"
	"fmt"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"net/url"
)

// parameterURL accepts a response from a previous HTTP operation or a URL
// resulting from a previous parameter operation.
func parameterURL(s contract.Step, values map[string]any) (*url.URL, error) {
	var raw string
	switch v := values[s.Input].(type) {
	case contract.Response:
		raw = v.URL
	case string:
		raw = v
	default:
		return nil, fmt.Errorf("%s is neither a response nor a URL", s.Input)
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return nil, fmt.Errorf("invalid HTTP URL in %s", s.Input)
	}
	return u, nil
}
func ParameterReplace(s contract.Step, values map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	u, err := parameterURL(s, values)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	q.Set(s.Parameter, s.Value)
	u.RawQuery = q.Encode()
	return u.String(), nil
}
func ParameterRemove(s contract.Step, values map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	u, err := parameterURL(s, values)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	q.Del(s.Parameter)
	u.RawQuery = q.Encode()
	return u.String(), nil
}
