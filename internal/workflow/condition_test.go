package workflow

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEvaluateCondition(t *testing.T) {
	v := map[string]any{"a": true, "b": false, "c": true}
	cases := map[string]bool{"a": true, "b": false, "a && !b": true, "a && b": false, "b || c": true, "!a || b": false, "b && c || a && !b": true}
	for expr, want := range cases {
		got, ok := EvaluateCondition(expr, v)
		if !ok || got != want {
			t.Errorf("%q = %v,%v want %v", expr, got, ok, want)
		}
	}
	if _, ok := EvaluateCondition("a && missing", v); ok {
		t.Error("missing name must fail closed")
	}
	if _, ok := EvaluateCondition("a && (b)", v); ok {
		t.Error("parentheses must be rejected")
	}
}

func writeWF(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "wf.yaml")
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

const headerWF = `id: test-headers
kind: vulnerability
name: Test
severity: low
cwe: CWE-693
owasp: A02:2025 Security Misconfiguration
area: R9 Configuration exposure
tags: headers, passive
references: https://owasp.org/
steps:
  - use: http.get
    path: ./
    save_as: page
  - use: response.header_exists
    input: page
    header: Content-Security-Policy
    save_as: has_csp
  - use: response.body_regex
    input: page
    value: '(?i)<html[^>]*>'
    save_as: html
result:
  confirmed_when: html && !has_csp
  status: potential
`

func TestLoadFileWithMetadataRegexAndExpression(t *testing.T) {
	d, err := LoadFile(writeWF(t, headerWF), DefaultRegistry())
	if err != nil {
		t.Fatal(err)
	}
	if d.CWE != "CWE-693" || !strings.HasPrefix(d.Area, "R9") || d.Steps[2].Value != "(?i)<html[^>]*>" {
		t.Fatalf("unexpected %+v", d)
	}
}

func TestValidationRejectsUnsafeOrMalformedWorkflows(t *testing.T) {
	bad := map[string]string{
		"bad cwe":           strings.Replace(headerWF, "CWE-693", "693", 1),
		"bad area":          strings.Replace(headerWF, "R9 Configuration exposure", "Config", 1),
		"bad regex":         strings.Replace(headerWF, `'(?i)<html[^>]*>'`, `'(unclosed'`, 1),
		"unknown name":      strings.Replace(headerWF, "html && !has_csp", "html && !nope", 1),
		"only negated":      strings.Replace(headerWF, "html && !has_csp", "!has_csp", 1),
		"unquoted brackets": strings.Replace(headerWF, `'(?i)<html[^>]*>'`, `(?i)<html[^>]*>`, 1),
		"bad reference":     strings.Replace(headerWF, "https://owasp.org/", "javascript:alert(1)", 1),
		"observation cwe":   strings.Replace(strings.Replace(headerWF, "kind: vulnerability", "kind: observation", 1), "status: potential", "status: observed", 1),
	}
	for name, body := range bad {
		if _, err := LoadFile(writeWF(t, body), DefaultRegistry()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A specialised verifier cannot be hidden inside an expression.
	verifier := `id: x
name: X
kind: vulnerability
steps:
  - use: http.get
    path: ./
    save_as: page
  - use: response.reflection_new
    input: page
    value: VULNORA_MARKER_123456
    save_as: refl
  - use: response.status_is
    input: page
    status: 200
    save_as: ok
result:
  confirmed_when: ok && refl
  status: confirmed
`
	if _, err := LoadFile(writeWF(t, verifier), DefaultRegistry()); err == nil {
		t.Error("reflection hidden in an expression was accepted")
	}
}

func TestExampleWorkflowsValidate(t *testing.T) {
	defs, err := Load(filepath.Join("..", "..", "examples", "workflows"), DefaultRegistry())
	if err != nil || len(defs) != 3 {
		t.Fatalf("examples: %v (%d)", err, len(defs))
	}
}
