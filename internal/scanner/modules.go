package scanner

import (
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
)

// Response is the minimal, immutable data provided to a built-in check.
type Response struct {
	URL        string
	StatusCode int
	Header     http.Header
	Body       string
}

// Module describes a programmatic vulnerability detector. Each module can
// implement its own analysis while returning the standard Finding shape.
type Module interface {
	ID() string
	Check(Response) []Finding
}

// BuiltinModules registers the Go-based detectors included with Vulnora.
// An additional module is enabled by adding it here; external JSON rules
// are loaded independently and require no recompilation.
func BuiltinModules() []Module {
	mods := []Module{phpErrorDisclosure{}, sessionCookieFlags{}}
	return append(mods, genericIndicatorModules()...)
}

type phpErrorDisclosure struct{}

func (phpErrorDisclosure) ID() string { return "php-error-disclosure" }

var phpErrorPattern = regexp.MustCompile(`(?i)(?:<b>)?(?:warning|fatal error|parse error|notice)(?:</b>)?\s*:`)

// Match an actual PHP diagnostic disclosing an absolute server-side PHP file
// path and a line number, not merely a word such as "error" or ".php".
// The matching path and any response body are never copied into the finding.
var phpDiagnosticTags = regexp.MustCompile(`(?s)<[^>]*>`)
var phpInternalPathLine = regexp.MustCompile(`(?i)\bin\s+(?:[a-z]:\\|/(?:var|srv|home|usr|opt|www)/)[^\r\n<>]{1,240}\.php\s+on line\s+[0-9]+\b`)

func (phpErrorDisclosure) Check(resp Response) []Finding {
	if resp.StatusCode < 200 || resp.StatusCode >= 500 || !phpErrorPattern.MatchString(resp.Body) {
		return nil
	}
	// Generic error messages can cause false positives; always record this
	// as potential, never as proof of a PHP weakness.
	if !strings.Contains(strings.ToLower(resp.Body), ".php") && !strings.Contains(strings.ToLower(resp.Body), "php ") {
		return nil
	}
	// Documentation pages frequently quote PHP warnings as examples;
	// their content is not proof of an error in the assessed request. Suppress
	// these static-text false positives, even when a code sample has paths.
	if parsed, err := url.Parse(resp.URL); err == nil {
		switch strings.ToLower(path.Ext(parsed.Path)) {
		case ".md", ".markdown", ".rst", ".txt":
			return nil
		}
	}
	// An exact diagnostic with an internal path is stronger evidence. Generic
	// potential warnings are only useful near the start of the response:
	// lengthy documentation can mention warnings inside later code examples.
	confirmed := phpInternalPathLine.MatchString(phpDiagnosticTags.ReplaceAllString(resp.Body, ""))
	if !confirmed && len(resp.Body) > 1024 && !phpErrorPattern.MatchString(resp.Body[:1024]) {
		return nil
	}
	status, name := "potential", "Possible PHP error disclosure"
	evidence := "Response resembles a PHP runtime error and references PHP"
	if confirmed {
		status, name = "confirmed", "PHP diagnostic internal path disclosure"
		evidence = "PHP diagnostic exposed an absolute internal PHP file path and line number (values redacted)"
	}
	finding := Finding{
		RuleID:   "php-error-disclosure",
		Name:     name,
		Severity: "low", Status: status, URL: resp.URL,
		Evidence:    evidence,
		Description: "A publicly visible error may disclose implementation details or paths.",
		Remediation: "Disable detailed error display in production and log diagnostics privately.",
	}
	if confirmed {
		finding.VerifiedEffect = "PHP diagnostic disclosed an internal PHP path and line number; actual file contents, credentials and further exploitation were not demonstrated"
		finding.ExploitabilityStatus = "bounded_effect_verified"
	}
	return []Finding{finding}
}
