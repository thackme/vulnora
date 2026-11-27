package response

import (
	"context"
	"errors"
	"net/url"
	"strings"

	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
)

// ContextForMarker is a conservative, non-executing lexical classification of
// the FIRST literal marker occurrence. It is a hint, not a browser HTML parse.
// Dynamic templates, malformed HTML and encoded markers can yield unknown.
func ContextForMarker(body, marker string) string {
	if marker == "" {
		return "unknown"
	}
	i := strings.Index(body, marker)
	if i < 0 {
		return "absent"
	}
	prefix := strings.ToLower(body[:i])
	if strings.LastIndex(prefix, "<!--") > strings.LastIndex(prefix, "-->") {
		return "html_comment"
	}
	lastTagStart := strings.LastIndex(prefix, "<")
	lastTagEnd := strings.LastIndex(prefix, ">")
	// A marker inside an opening tag is potentially an attribute value.
	if lastTagStart > lastTagEnd {
		segment := body[lastTagStart:i]
		if strings.HasPrefix(segment, "<!--") {
			return "html_comment"
		}
		if strings.ContainsAny(segment, "\"'") && strings.Contains(segment, "=") {
			return "html_attribute"
		}
		return "html_tag"
	}
	scriptOpen := strings.LastIndex(prefix, "<script")
	scriptClose := strings.LastIndex(prefix, "</script")
	if scriptOpen > scriptClose && scriptOpen >= 0 {
		return "script_element"
	}
	styleOpen := strings.LastIndex(prefix, "<style")
	styleClose := strings.LastIndex(prefix, "</style")
	if styleOpen > styleClose && styleOpen >= 0 {
		return "style_element"
	}
	if lastTagEnd < 0 {
		return "unknown"
	}
	return "html_text"
}

// ReflectionContextObserved classifies a *new* controlled literal reflection
// only if baseline and probe are HTML responses with matching endpoint URL.
// This operation does not execute scripts or imply XSS exploitability.
func ReflectionContextObserved(s contract.Step, values map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	probe, ok1 := values[s.Input].(contract.Response)
	base, ok2 := values[s.Baseline].(contract.Response)
	if !ok1 || !ok2 {
		return nil, errors.New("reflection context requires response and baseline")
	}
	if len(s.Value) < 12 || len(s.Value) > 128 || strings.ContainsAny(s.Value, "\r\n") {
		return nil, errors.New("invalid reflection context marker")
	}
	ct := strings.ToLower(probe.Headers.Get("Content-Type"))
	if probe.Status != 200 || base.Status != 200 || (!strings.Contains(ct, "text/html") && !strings.Contains(ct, "text/plain")) {
		return false, nil
	}
	if strings.Contains(base.Body, s.Value) || !strings.Contains(probe.Body, s.Value) {
		return false, nil
	}
	// Require both responses to come from the same origin/path.
	if !sameResource(base.URL, probe.URL) {
		return false, nil
	}
	return (strings.Contains(ct, "text/plain") || ContextForMarker(probe.Body, s.Value) != "unknown"), nil
}

func sameResource(a, b string) bool {
	x, e1 := url.Parse(a)
	y, e2 := url.Parse(b)
	return e1 == nil && e2 == nil && x.Scheme == y.Scheme && x.Host == y.Host && x.Path == y.Path
}
