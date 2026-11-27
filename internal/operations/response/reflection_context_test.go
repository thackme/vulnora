package response

import (
	"context"
	"net/http"
	"testing"

	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
)

const testMarker = "VULNORA_TEST_MARKER_2026"

func TestContextForMarker(t *testing.T) {
	cases := []struct{ body, want string }{
		{`<div>VULNORA_TEST_MARKER_2026</div>`, "html_text"},
		{`<div data-x="VULNORA_TEST_MARKER_2026">x</div>`, "html_attribute"},
		{`<script>let x="VULNORA_TEST_MARKER_2026";</script>`, "script_element"},
		{`<style>/*VULNORA_TEST_MARKER_2026*/</style>`, "style_element"},
		{`<!-- VULNORA_TEST_MARKER_2026 -->`, "html_comment"},
		{`<p>nothing</p>`, "absent"},
	}
	for _, tc := range cases {
		if got := ContextForMarker(tc.body, testMarker); got != tc.want {
			t.Errorf("%q: got %s want %s", tc.body, got, tc.want)
		}
	}
}
func TestReflectionContextObservedNegativeCases(t *testing.T) {
	base := contract.Response{URL: "http://test.invalid/a?q=old", Status: 200, Headers: http.Header{"Content-Type": []string{"text/html"}}, Body: "<div>baseline</div>"}
	probe := contract.Response{URL: "http://test.invalid/a?q=new", Status: 200, Headers: http.Header{"Content-Type": []string{"text/html"}}, Body: "<div>" + testMarker + "</div>"}
	s := contract.Step{Input: "probe", Baseline: "base", Value: testMarker}
	run := func(a, b contract.Response) bool {
		t.Helper()
		v, err := ReflectionContextObserved(s, map[string]any{"probe": a, "base": b}, nil, context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return v == true
	}
	if !run(probe, base) {
		t.Fatal("expected benign new reflection")
	}
	same := base
	same.Body = probe.Body
	if run(probe, same) {
		t.Fatal("baseline marker must suppress observation")
	}
	wrong := probe
	wrong.URL = "http://other.invalid/a"
	if run(wrong, base) {
		t.Fatal("cross-origin comparison should fail")
	}
	plain := probe
	plain.Headers = http.Header{"Content-Type": []string{"application/json"}}
	if run(plain, base) {
		t.Fatal("unsupported content type should not classify")
	}
}
