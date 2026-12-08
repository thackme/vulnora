package response

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/thackme/vulnora/internal/operations/contract"
)

// Generic matchers for workflow authors. They only read a response that an
// earlier step already fetched; none of them sends a request.

const maxPatternLen = 256

var (
	patternMu    sync.Mutex
	patternCache = map[string]*regexp.Regexp{}
)

// CompilePattern compiles a workflow regex (Go RE2: linear time, no
// backtracking) with a length cap. Exported so validation can reuse it.
func CompilePattern(p string) (*regexp.Regexp, error) {
	if p == "" || len(p) > maxPatternLen {
		return nil, fmt.Errorf("pattern must be 1-%d characters", maxPatternLen)
	}
	patternMu.Lock()
	defer patternMu.Unlock()
	if re, ok := patternCache[p]; ok {
		return re, nil
	}
	re, err := regexp.Compile(p)
	if err != nil {
		return nil, err
	}
	patternCache[p] = re
	return re, nil
}

// SplitWords splits a "||"-separated word list.
func SplitWords(v string) []string {
	var out []string
	for _, w := range strings.Split(v, "||") {
		if w = strings.TrimSpace(w); w != "" {
			out = append(out, strings.ToLower(w))
		}
	}
	return out
}

// ParseStatusList parses "200,301,302".
func ParseStatusList(v string) ([]int, error) {
	var out []int
	for _, p := range strings.Split(v, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(p))
		if err != nil || n < 100 || n > 599 {
			return nil, fmt.Errorf("invalid status %q", p)
		}
		out = append(out, n)
	}
	return out, nil
}

const maxScanBody = 2 << 20

func body(r contract.Response) string {
	if len(r.Body) > maxScanBody {
		return r.Body[:maxScanBody]
	}
	return r.Body
}

// BodyRegex: true when the body matches the `value` regex.
func BodyRegex(s contract.Step, v map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	r, e := get(s, v)
	if e != nil {
		return nil, e
	}
	re, err := CompilePattern(s.Value)
	if err != nil {
		return nil, err
	}
	return validContent(r) && re.MatchString(body(r)), nil
}

// HeaderRegex: true when the named `header` matches the `value` regex.
func HeaderRegex(s contract.Step, v map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	r, e := get(s, v)
	if e != nil {
		return nil, e
	}
	re, err := CompilePattern(s.Value)
	if err != nil {
		return nil, err
	}
	for _, h := range r.Headers.Values(s.Header) {
		if re.MatchString(h) {
			return true, nil
		}
	}
	return false, nil
}

// BodyContainsAny: true when the body contains any word of `value` ("a || b").
func BodyContainsAny(s contract.Step, v map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	r, e := get(s, v)
	if e != nil {
		return nil, e
	}
	b := strings.ToLower(body(r))
	for _, w := range SplitWords(s.Value) {
		if strings.Contains(b, w) {
			return validContent(r), nil
		}
	}
	return false, nil
}

// BodyContainsAll: true when the body contains every word of `value`.
func BodyContainsAll(s contract.Step, v map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	r, e := get(s, v)
	if e != nil {
		return nil, e
	}
	b := strings.ToLower(body(r))
	words := SplitWords(s.Value)
	for _, w := range words {
		if !strings.Contains(b, w) {
			return false, nil
		}
	}
	return validContent(r) && len(words) > 0, nil
}

// StatusIn: true when the HTTP status is one of `value` ("200,301").
func StatusIn(s contract.Step, v map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	r, e := get(s, v)
	if e != nil {
		return nil, e
	}
	codes, err := ParseStatusList(s.Value)
	if err != nil {
		return nil, err
	}
	for _, c := range codes {
		if r.Status == c {
			return true, nil
		}
	}
	return false, nil
}
