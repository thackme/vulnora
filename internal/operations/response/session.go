package response

import (
	"context"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"net/http"
	"net/url"
	"strings"
)

func AuthChallenge(s contract.Step, values map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	r, e := get(s, values)
	if e != nil {
		return nil, e
	}
	if r.Status == 401 || r.Status == 403 {
		return true, nil
	}
	location := r.Headers.Get("Location")
	if r.Status >= 300 && r.Status < 400 && location != "" {
		u, err := url.Parse(location)
		if err == nil && (strings.Contains(strings.ToLower(u.Path), "login") || strings.Contains(strings.ToLower(u.Path), "signin")) {
			return true, nil
		}
	}
	return false, nil
}
func CookieSecure(s contract.Step, values map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	r, e := get(s, values)
	if e != nil {
		return nil, e
	}
	for _, c := range (&http.Response{Header: r.Headers}).Cookies() {
		if c.Name == s.Value {
			return c.Secure, nil
		}
	}
	return false, nil
}
func CookieHTTPOnly(s contract.Step, values map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	r, e := get(s, values)
	if e != nil {
		return nil, e
	}
	for _, c := range (&http.Response{Header: r.Headers}).Cookies() {
		if c.Name == s.Value {
			return c.HttpOnly, nil
		}
	}
	return false, nil
}
