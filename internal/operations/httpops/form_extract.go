package httpops

import (
	"context"
	"errors"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"html"
	"net/url"
	"regexp"
	"strings"
)

// FormExtract extracts bounded, quoted HTML form input values from a specifically
// approved action URL. It never submits the form or exports token values.
// Unsupported elements (select, textarea, JS-generated forms) fail closed.
var formTag = regexp.MustCompile(`(?is)<form\b[^>]*>.*?</form\s*>`)
var inputTag = regexp.MustCompile(`(?is)<input\b[^>]*>`)
var attrPattern = regexp.MustCompile(`(?i)([a-z][a-z0-9_-]*)\s*=\s*(?:"([^"]*)"|'([^']*)')`)

func attrs(tag string) map[string]string {
	out := map[string]string{}
	for _, m := range attrPattern.FindAllStringSubmatch(tag, -1) {
		key := strings.ToLower(m[1])
		if _, ok := out[key]; ok {
			return nil
		}
		out[key] = html.UnescapeString(m[2] + m[3])
	}
	return out
}
func FormExtract(s contract.Step, values map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	res, ok := values[s.Input].(contract.Response)
	if !ok || res.Status != 200 || len(res.Body) > 65536 || len(res.Body) == 0 {
		return nil, errors.New("expected bounded HTTP 200 HTML response")
	}
	if !strings.Contains(strings.ToLower(res.Headers.Get("Content-Type")), "text/html") {
		return nil, errors.New("form extraction requires HTML content type")
	}
	base, err := url.Parse(res.URL)
	if err != nil {
		return nil, err
	}
	approved, err := url.Parse(s.Value)
	if err != nil {
		return nil, err
	}
	action := base.ResolveReference(approved)
	if action.Scheme != base.Scheme || action.Host != base.Host || action.RawQuery != "" || action.Fragment != "" {
		return nil, errors.New("approved form action must remain same-origin without query")
	}
	if action.Path != approved.Path && !strings.HasPrefix(s.Value, "./") {
		return nil, errors.New("invalid approved action")
	}
	found := 0
	var result string
	for _, form := range formTag.FindAllString(res.Body, -1) {
		i := strings.Index(form, ">")
		if i < 0 {
			continue
		}
		fa := attrs(form[:i+1])
		if fa == nil {
			return nil, errors.New("duplicate form attributes")
		}
		if strings.ToUpper(fa["method"]) != "POST" {
			continue
		}
		rawAction := fa["action"]
		if rawAction == "" {
			continue
		}
		au, err := url.Parse(rawAction)
		if err != nil {
			continue
		}
		resolved := base.ResolveReference(au)
		if resolved.String() != action.String() {
			continue
		}
		if strings.Contains(strings.ToLower(fa["enctype"]), "multipart/") || (fa["enctype"] != "" && !strings.EqualFold(fa["enctype"], "application/x-www-form-urlencoded")) {
			return nil, errors.New("unsupported form encoding")
		}
		found++
		if found > 1 {
			return nil, errors.New("multiple forms match the approved action")
		}
		vals := url.Values{}
		for _, in := range inputTag.FindAllString(form, -1) {
			a := attrs(in)
			if a == nil {
				return nil, errors.New("duplicate input attributes")
			}
			name := a["name"]
			if name == "" {
				continue
			}
			typ := strings.ToLower(a["type"])
			switch typ {
			case "", "hidden", "text":
			default:
				return nil, errors.New("unsupported input type in approved form")
			}
			if len(name) > 128 || len(a["value"]) > 512 || len(vals) >= 32 {
				return nil, errors.New("form input limits exceeded")
			}
			if _, ok := vals[name]; ok {
				return nil, errors.New("duplicate form field")
			}
			vals.Set(name, a["value"])
		}
		if len(vals) == 0 {
			return nil, errors.New("approved form has no supported inputs")
		}
		result = vals.Encode()
		if len(result) > 2048 {
			return nil, errors.New("form exceeds encoded size limit")
		}
	}
	if found != 1 {
		return nil, errors.New("approved POST form not found")
	}
	return result, nil
}
