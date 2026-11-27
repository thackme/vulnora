package inputinventory

import "testing"

func TestHTMLReflectionContexts(t *testing.T) {
	cases := []struct{ body, value, expected string }{
		{`<p>world</p>`, "world", "html_text"},
		{`<p title="world">ok</p>`, "world", "html_attribute"},
		{`<script>const a = "world";</script>`, "world", "script_content"},
		{`<!-- world -->`, "world", "html_comment"},
		{`<style>/* world */</style>`, "world", "style_content"},
		{`<p>unchanged</p>`, "world", ""},
	}
	for _, tt := range cases {
		got := analyzeHTMLReflection([]byte(tt.body), tt.value)
		if tt.expected == "" {
			if got.Outcome != "not_reflected" {
				t.Fatalf("unexpected %+v", got)
			}
			continue
		}
		if len(got.Contexts) != 1 || got.Contexts[0].Context != tt.expected {
			t.Fatalf("for %s: %+v", tt.body, got)
		}
	}
}
func TestHTMLReflectionEscaped(t *testing.T) {
	got := analyzeHTMLReflection([]byte(`<p>&lt;abc&gt;</p>`), `<abc>`)
	if got.EncodedMatches != 1 || got.LiteralMatches != 0 || got.Outcome != "reflection_observed" {
		t.Fatalf("unexpected %+v", got)
	}
}
func TestReflectionLimit(t *testing.T) {
	b := []byte("<p>" + "world" + "</p>")
	got := analyzeHTMLReflection(b, "world")
	if got.Truncated || got.LiteralMatches != 1 {
		t.Fatal(got)
	}
}
