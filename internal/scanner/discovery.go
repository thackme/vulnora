package scanner

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"html"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// v0.2 intentionally uses a small HTML extractor: this is not a browser or JS crawler.
var hrefPattern = regexp.MustCompile(`(?is)\bhref\s*=\s*(?:"([^"'#]+)"|'([^'#]+)'|([^\s>"'#]+))`)
var formPattern = regexp.MustCompile(`(?is)<form\b([^>]*)>(.*?)</form\s*>`)
var inputPattern = regexp.MustCompile(`(?is)<(input|select|textarea|button)\b([^>]*)>`)
var attrPattern = regexp.MustCompile(`(?is)([a-z][a-z0-9_-]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
var phpErrVersion = regexp.MustCompile(`(?i)PHP/[0-9]+(?:\.[0-9]+)*`)

func attributes(s string) map[string]string {
	m := map[string]string{}
	for _, a := range attrPattern.FindAllStringSubmatch(s, -1) {
		m[strings.ToLower(a[1])] = firstNotEmpty(a[2], a[3], a[4])
	}
	return m
}
func firstNotEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}
func isHTML(contentType, body string) bool {
	return strings.Contains(strings.ToLower(contentType), "html") || (contentType == "" && (strings.Contains(strings.ToLower(body), "<html") || strings.Contains(strings.ToLower(body), "<a ")))
}
func extractLinks(page, body string) []string {
	base, _ := url.Parse(page)
	var out []string
	seen := map[string]bool{}
	for _, m := range hrefPattern.FindAllStringSubmatch(body, -1) {
		ref, err := url.Parse(html.UnescapeString(strings.TrimSpace(firstNotEmpty(m[1], m[2], m[3]))))
		if err != nil || ref.Scheme != "" && (ref.Scheme != "http" && ref.Scheme != "https") {
			continue
		}
		v := normalizeURL(base.ResolveReference(ref)).String()
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

// ExtractForms returns the same value-free form identities used by discovery.
func ExtractForms(page, body string) []Form { return extractForms(page, body) }

func extractForms(page, body string) []Form {
	base, _ := url.Parse(page)
	out := []Form{}
	for _, m := range formPattern.FindAllStringSubmatch(body, -1) {
		attrs := attributes(m[1])
		action := page
		if attrs["action"] != "" {
			if ref, err := url.Parse(html.UnescapeString(attrs["action"])); err == nil && (ref.Scheme == "" || ref.Scheme == "http" || ref.Scheme == "https") {
				action = normalizeURL(base.ResolveReference(ref)).String()
			}
		}
		method := strings.ToUpper(attrs["method"])
		if method == "" {
			method = "GET"
		}
		fields := []string{}
		controls := []FormControl{}
		safeSubmitName, safeSubmitValue := "", ""
		submitCount := 0
		seen := map[string]bool{}
		for _, input := range inputPattern.FindAllStringSubmatch(m[2], -1) {
			tag := strings.ToLower(input[1])
			a := attributes(input[2])
			name := strings.TrimSpace(a["name"])
			if name == "" || seen[name] {
				continue
			}
			seen[name] = true
			kind := strings.ToLower(a["type"])
			if kind == "" {
				if tag == "button" {
					kind = "submit"
				} else if tag == "input" {
					kind = "text"
				} else {
					kind = tag
				}
			}
			role := "testable_input"
			switch kind {
			case "submit", "button", "image", "reset":
				role = "submit_control"
			case "hidden":
				role = "support_field"
			case "password", "file":
				role = "sensitive_input"
			case "checkbox", "radio":
				role = "choice_input"
			}
			if tag == "button" {
				role = "submit_control"
			}
			if tag == "select" {
				role = "choice_input"
			}
			required := regexp.MustCompile(`(?i)\brequired(?:\s|=|/|$)`).MatchString(input[2])
			disabled := regexp.MustCompile(`(?i)\bdisabled(?:\s|=|/|$)`).MatchString(input[2])
			controls = append(controls, FormControl{Name: name, Type: kind, Role: role, Required: required, Disabled: disabled})
			if tag == "input" && kind == "submit" && !disabled {
				submitCount++
				value := html.UnescapeString(a["value"])
				safeText := regexp.MustCompile(`^[A-Za-z0-9 _-]{1,32}$`)
				unsafeAction := regexp.MustCompile(`(?i)(delete|remove|logout|reset|disable|drop|truncate|destroy|purchase|payment|transfer|shutdown|reboot|update|save|create|upload|install|execute)`)
				if safeText.MatchString(name) &&
					safeText.MatchString(value) &&
					!unsafeAction.MatchString(name) &&
					!unsafeAction.MatchString(value) {
					safeSubmitName, safeSubmitValue = name, value
				}
			}
			fields = append(fields, name)
		}
		if method != "GET" || submitCount != 1 {
			safeSubmitName, safeSubmitValue = "", ""
		}
		sort.Strings(fields)
		sort.Slice(controls, func(i, j int) bool { return controls[i].Name < controls[j].Name })
		enctype := strings.ToLower(strings.TrimSpace(attrs["enctype"]))
		if enctype == "" {
			enctype = "application/x-www-form-urlencoded"
		}
		// Identity is derived from source page, form ordinal and structural fields.
		// No raw HTML, credentials or hidden values enter the identifier.
		identity := fmt.Sprintf("%s\x00%d\x00%s\x00%s\x00%s", page, len(out), action, method, strings.Join(fields, ","))
		sum := sha256.Sum256([]byte(identity))
		out = append(out, Form{ID: "form_" + hex.EncodeToString(sum[:8]), Page: page, Action: action, Method: method, Fields: fields, Enctype: enctype, Controls: controls, safeSubmitName: safeSubmitName, safeSubmitValue: safeSubmitValue})
	}
	return out
}
func fingerprint(r Response, out map[string]Technology) {
	add := func(name, evidence, confidence string) {
		if _, ok := out[name]; !ok {
			out[name] = Technology{Name: name, Evidence: evidence, Confidence: confidence}
		}
	}
	if v := r.Header.Get("X-Powered-By"); strings.Contains(strings.ToLower(v), "php") {
		add("PHP", "X-Powered-By: "+v, "high")
	}
	if strings.HasSuffix(strings.ToLower(mustURL(r.URL).Path), ".php") {
		add("PHP", "Observed .php endpoint", "medium")
	}
	if v := r.Header.Get("Set-Cookie"); strings.Contains(strings.ToLower(v), "phpsessid") {
		add("PHP", "PHPSESSID cookie name", "medium")
	}
	if v := r.Header.Get("X-Powered-By"); strings.Contains(strings.ToLower(v), "asp.net") {
		add("ASP.NET", "X-Powered-By: "+v, "high")
	}
	if strings.HasSuffix(strings.ToLower(mustURL(r.URL).Path), ".aspx") {
		add("ASP.NET", "Observed .aspx endpoint", "medium")
	}
	if v := r.Header.Get("Server"); v != "" {
		add("HTTP Server", "Server: "+v, "medium")
	}
	if v := r.Header.Get("X-Powered-By"); phpErrVersion.MatchString(v) {
		add("PHP version disclosed", phpErrVersion.FindString(v), "high")
	}
}
