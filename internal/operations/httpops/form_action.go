package httpops

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
)

// FormAction resolves the exactly-one approved POST form action without submitting it.
// Only a same-origin, query-free action is returned, and caller must explicitly
// choose the approved action in s.Value. Redirect and scope rules remain enforced
// by the scanner's transport at request time.
func FormAction(s contract.Step, values map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	res, ok := values[s.Input].(contract.Response)
	if !ok || res.Status != 200 || len(res.Body) == 0 || len(res.Body) > 65536 ||
		!strings.Contains(strings.ToLower(res.Headers.Get("Content-Type")), "text/html") {
		return nil, errors.New("form action requires bounded HTTP 200 HTML response")
	}
	base, err := url.Parse(res.URL)
	if err != nil || base.Scheme == "" || base.Host == "" || base.User != nil {
		return nil, errors.New("invalid form page URL")
	}
	approved, err := url.Parse(s.Value)
	if err != nil || approved.User != nil || approved.RawQuery != "" || approved.Fragment != "" {
		return nil, errors.New("invalid approved form action")
	}
	target := base.ResolveReference(approved)
	if target.Scheme != base.Scheme || target.Host != base.Host || target.User != nil || target.RawQuery != "" || target.Fragment != "" {
		return nil, errors.New("approved form action must remain same-origin without query")
	}
	found := 0
	for _, form := range formTag.FindAllString(res.Body, -1) {
		i := strings.Index(form, ">")
		if i < 0 {
			continue
		}
		fa := attrs(form[:i+1])
		if fa == nil {
			return nil, errors.New("duplicate form attributes")
		}
		if !strings.EqualFold(fa["method"], "POST") {
			continue
		}
		rawAction := fa["action"]
		if rawAction == "" {
			continue
		}
		parsed, err := url.Parse(rawAction)
		if err != nil || parsed.User != nil {
			continue
		}
		resolved := base.ResolveReference(parsed)
		if resolved.String() != target.String() {
			continue
		}
		if strings.Contains(strings.ToLower(fa["enctype"]), "multipart/") || (fa["enctype"] != "" && !strings.EqualFold(fa["enctype"], "application/x-www-form-urlencoded")) {
			return nil, errors.New("unsupported POST form encoding")
		}
		found++
		if found > 1 {
			return nil, errors.New("multiple POST forms match approved action")
		}
	}
	if found != 1 {
		return nil, fmt.Errorf("approved POST form action not found")
	}
	return target.String(), nil
}
