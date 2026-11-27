package php

import (
	"context"
	"fmt"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"strings"
)

func get(s contract.Step, v map[string]any) (contract.Response, error) {
	r, ok := v[s.Input].(contract.Response)
	if !ok {
		return r, fmt.Errorf("%s is not a response", s.Input)
	}
	return r, nil
}
func ErrorDetect(s contract.Step, v map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	r, e := get(s, v)
	if e != nil {
		return nil, e
	}
	return r.Status >= 200 && r.Status < 400 && errRX.MatchString(r.Body), nil
}
func VersionDisclosed(s contract.Step, v map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	r, e := get(s, v)
	if e != nil {
		return nil, e
	}
	return r.Status >= 200 && r.Status < 400 && versionRX.MatchString(r.Headers.Get("X-Powered-By")), nil
}

// InfoPageDetect requires two recognizable phpinfo() page signals, rather than
// merely finding a version string in arbitrary page content.
func InfoPageDetect(s contract.Step, v map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	r, e := get(s, v)
	if e != nil {
		return nil, e
	}
	body := strings.ToLower(r.Body)
	return r.Status == 200 && strings.Contains(body, "php version") && (strings.Contains(body, "phpinfo()") || strings.Contains(body, "php credits") || strings.Contains(body, "php configuration")), nil
}
