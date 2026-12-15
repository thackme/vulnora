package operations

import (
	"sort"
	"strings"
)

// Safety classes, from least to most intrusive.
const (
	// ClassPassive reads data an earlier step already has; no request.
	ClassPassive = "passive"
	// ClassBuild prepares a URL, form or body for a later step; no request.
	ClassBuild = "build"
	// ClassRequest sends an ordinary in-scope request (normally GET).
	ClassRequest = "request"
	// ClassActive sends controlled test input or state-changing requests.
	// Workflows using it run only with -active (and lab approvals where the
	// operator requires them) and count against the active request budget.
	ClassActive = "active"
)

// OperatorInfo documents one operator for workflow authors.
type OperatorInfo struct {
	Name    string `json:"name"`
	Class   string `json:"safety_class"`
	Fields  string `json:"fields"`
	Returns string `json:"returns"`
	Summary string `json:"summary"`
}

// documented holds hand-written entries for the generic operators most
// workflow authors use. Everything else gets a class from its prefix.
var documented = map[string]OperatorInfo{
	"http.get":                   {Class: ClassRequest, Fields: "path (relative, e.g. ./file.php) | input (URL from a build step)", Returns: "response", Summary: "GET an in-scope URL."},
	"http.request":               {Class: ClassRequest, Fields: "method, path, auth_context, body", Returns: "response", Summary: "In-scope request; non-GET methods are limited by validation and need -active."},
	"http.parameter_replace":     {Class: ClassBuild, Fields: "input, parameter, value", Returns: "URL", Summary: "Copy a URL with one query parameter set to value."},
	"http.parameter_remove":      {Class: ClassBuild, Fields: "input, parameter", Returns: "URL", Summary: "Copy a URL without one query parameter."},
	"response.status_is":         {Class: ClassPassive, Fields: "input, status", Returns: "bool", Summary: "HTTP status equals status."},
	"response.status_in":         {Class: ClassPassive, Fields: "input, value (e.g. 200,301)", Returns: "bool", Summary: "HTTP status is in the list."},
	"response.body_contains":     {Class: ClassPassive, Fields: "input, value", Returns: "bool", Summary: "Body contains text (case-insensitive, 2xx/3xx only)."},
	"response.body_not_contains": {Class: ClassPassive, Fields: "input, value", Returns: "bool", Summary: "Body does not contain text (2xx/3xx only)."},
	"response.body_contains_any": {Class: ClassPassive, Fields: "input, value (a || b || c)", Returns: "bool", Summary: "Body contains at least one of the words."},
	"response.body_contains_all": {Class: ClassPassive, Fields: "input, value (a || b || c)", Returns: "bool", Summary: "Body contains every word."},
	"response.body_regex":        {Class: ClassPassive, Fields: "input, value (RE2 regex, quote it)", Returns: "bool", Summary: "Body matches a regular expression (linear-time RE2, max 256 chars)."},
	"response.header_exists":     {Class: ClassPassive, Fields: "input, header", Returns: "bool", Summary: "Response has the header."},
	"response.header_contains":   {Class: ClassPassive, Fields: "input, header, value", Returns: "bool", Summary: "Header value contains text."},
	"response.header_regex":      {Class: ClassPassive, Fields: "input, header, value (regex)", Returns: "bool", Summary: "Header value matches a regular expression."},
	"response.content_type_is":   {Class: ClassPassive, Fields: "input, value", Returns: "bool", Summary: "Content-Type media type equals value."},
	"response.cookie_secure":     {Class: ClassPassive, Fields: "input, value (cookie name)", Returns: "bool", Summary: "Named Set-Cookie has Secure."},
	"response.cookie_httponly":   {Class: ClassPassive, Fields: "input, value (cookie name)", Returns: "bool", Summary: "Named Set-Cookie has HttpOnly."},
	"response.compare":           {Class: ClassPassive, Fields: "input, baseline", Returns: "bool", Summary: "Two responses differ meaningfully."},
	"response.phpinfo_public":    {Class: ClassPassive, Fields: "input", Returns: "bool", Summary: "Response is a public phpinfo() page."},
	"php.error_detect":           {Class: ClassPassive, Fields: "input", Returns: "bool", Summary: "Response shows a PHP error message."},
	"php.version_disclosed":      {Class: ClassPassive, Fields: "input", Returns: "bool", Summary: "Response discloses a PHP version."},
	"php.info_page_detect":       {Class: ClassPassive, Fields: "input", Returns: "bool", Summary: "Response looks like phpinfo() output."},
	"advisory.upstream_affected": {Class: ClassPassive, Fields: "value (CVE ID)", Returns: "bool", Summary: "Detected PHP version is in the advisory's affected range."},
	"verify.cve_2024_4577_marker": {Class: ClassActive, Fields: "none (scanner-approved endpoint only)", Returns: "bool", Summary: "Bounded PHP-CGI CVE-2024-4577 PHP echo proof; four requests, negative control, no shell, requires explicit authorization."},
	"verify.cve_2017_9841_marker": {Class: ClassActive, Fields: "none (scanner-approved endpoint only)", Returns: "bool", Summary: "Bounded PHPUnit CVE-2017-9841 PHP echo proof; four requests, negative control, no shell, requires explicit authorization."},
	"time.wait":                  {Class: ClassPassive, Fields: "seconds (1-15)", Returns: "-", Summary: "Pause between steps."},
	"verify.sql_boolean_get":     {Class: ClassActive, Fields: "input (candidate response), parameter (@parameter)", Returns: "bool", Summary: "Bounded read-only boolean SQL differential over a discovered GET parameter (-active)."},
	"verify.sql_error_get":       {Class: ClassActive, Fields: "input (candidate response), parameter (@parameter)", Returns: "bool", Summary: "Error-based SQL check: one apostrophe vs a balanced quote, read-only, GET-only (-active)."},
}

// Catalog lists every registered operator with its safety class.
func Catalog() []OperatorInfo {
	out := []OperatorInfo{}
	for name := range DefaultRegistry() {
		info, ok := documented[name]
		if !ok {
			info = OperatorInfo{Class: classFromName(name), Fields: "see source", Returns: "see source", Summary: summaryFromName(name)}
		}
		info.Name = name
		out = append(out, info)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func classFromName(name string) string {
	switch {
	case strings.HasPrefix(name, "response."), strings.HasPrefix(name, "php."), strings.HasPrefix(name, "advisory."):
		return ClassPassive
	case strings.HasPrefix(name, "http.form_get_url"), strings.HasPrefix(name, "http.form_e"), strings.HasPrefix(name, "http.form_field"), strings.HasPrefix(name, "http.form_action"), strings.HasPrefix(name, "http.multipart"), strings.HasPrefix(name, "http.chain_token_bind"):
		return ClassBuild
	case strings.HasPrefix(name, "http."):
		return ClassRequest
	default: // verify.*, auth.*
		return ClassActive
	}
}

func summaryFromName(name string) string {
	switch {
	case strings.HasPrefix(name, "verify."):
		return "Specialised bounded verifier with fixed, non-destructive controls."
	case strings.HasPrefix(name, "auth."):
		return "Authentication step for approved lab contexts."
	}
	return "See operator source."
}
