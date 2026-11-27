package httpops

import (
	"context"
	"errors"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"net/url"
	"strings"
)

// FormGetURL selects exactly one same-endpoint GET form containing the approved
// parameter and named Submit control. It preserves that control's value.
func FormGetURL(s contract.Step, values map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	r, ok := values[s.Input].(contract.Response)
	if !ok || r.Status != 200 || !strings.EqualFold(r.Method, "GET") || len(r.Body) > 65536 || !strings.Contains(strings.ToLower(r.Headers.Get("Content-Type")), "text/html") {
		return nil, errors.New("approved bounded GET form page required")
	}
	page, err := url.Parse(r.URL)
	if err != nil || page.Host == "" {
		return nil, errors.New("invalid form page URL")
	}
	submitName := s.Value
	if submitName == "" {
		submitName = "Submit"
	}
	found := 0
	var selected string
	for _, block := range formTag.FindAllString(r.Body, -1) {
		idx := strings.Index(block, ">")
		if idx < 0 {
			continue
		}
		fa := attrs(block[:idx+1])
		if fa == nil || !strings.EqualFold(fa["method"], "GET") {
			continue
		}
		u := page
		if fa["action"] != "" {
			rel, e := url.Parse(fa["action"])
			if e != nil {
				continue
			}
			u = page.ResolveReference(rel)
		}
		if u.Scheme != page.Scheme || u.Host != page.Host || u.Path != page.Path || u.RawQuery != "" {
			continue
		}
		targetFound, submitFound := false, false
		submitValue := ""
		for _, tag := range inputTag.FindAllString(block, -1) {
			a := attrs(tag)
			if a == nil {
				return nil, errors.New("ambiguous form attributes")
			}
			if a["name"] == s.Parameter {
				targetFound = true
			}
			if a["name"] == submitName && strings.EqualFold(a["type"], "submit") {
				if submitFound {
					return nil, errors.New("ambiguous submit controls")
				}
				submitFound = true
				submitValue = a["value"]
			}
		}
		if !targetFound || !submitFound || submitValue == "" {
			continue
		}
		found++
		q := u.Query()
		q.Set(s.Parameter, "1")
		q.Set(submitName, submitValue)
		u.RawQuery = q.Encode()
		selected = u.String()
	}
	if found != 1 {
		return nil, errors.New("unique approved GET form with parameter and Submit control not found")
	}
	return selected, nil
}
