package scanner

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
)

type namedContextSpec struct {
	Type      string `json:"type"`
	CookieEnv string `json:"cookie_env"`
}

// loadNamedContexts never returns an environment variable name or secret in error messages.
func loadNamedContexts(path string) (map[string]string, error) {
	result := map[string]string{}
	if path == "" {
		return result, nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, errors.New("cannot open authentication contexts file")
	}
	if info.Size() > 16384 || info.Size() == 0 {
		return nil, errors.New("invalid authentication contexts file size")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.New("cannot read authentication contexts file")
	}
	var specs map[string]namedContextSpec
	if err := json.Unmarshal(data, &specs); err != nil {
		return nil, errors.New("invalid authentication contexts JSON")
	}
	if len(specs) == 0 || len(specs) > 8 {
		return nil, errors.New("authentication contexts must contain 1 to 8 named entries")
	}
	namePattern := regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
	envPattern := regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)
	for name, spec := range specs {
		if !namePattern.MatchString(name) || name == "anonymous" || name == "configured" {
			return nil, fmt.Errorf("invalid or reserved authentication context name %q", name)
		}
		if spec.Type != "cookie" || !envPattern.MatchString(spec.CookieEnv) {
			return nil, fmt.Errorf("invalid configuration for context %q", name)
		}
		cookie := os.Getenv(spec.CookieEnv)
		if cookie == "" || strings.ContainsAny(cookie, "\r\n") || len(cookie) > 4096 {
			return nil, fmt.Errorf("missing or invalid credential environment variable for context %q", name)
		}
		result[name] = cookie
	}
	return result, nil
}

func effectiveAuthContext(name string) string {
	if name == "" {
		return "configured"
	}
	return name
}
