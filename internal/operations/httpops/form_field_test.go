package httpops

import (
	"context"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"net/url"
	"strings"
	"testing"
)

func TestFormFieldReplacePreservesOtherFields(t *testing.T) {
	original := "csrf=LAB_TOKEN_ONLY_2026&mode=preview&note=VULNORA_BASELINE_SAFE_2026"
	val, err := FormFieldReplace(contract.Step{Input: "encoded", Parameter: "note", Value: "VULNORA_PROBE_APPROVED_SAFE_2026"}, map[string]any{"encoded": original}, nil, context.Background())
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := url.ParseQuery(val.(string))
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Get("csrf") != "LAB_TOKEN_ONLY_2026" || parsed.Get("mode") != "preview" || parsed.Get("note") != "VULNORA_PROBE_APPROVED_SAFE_2026" {
		t.Fatalf("other fields modified: %v", parsed)
	}
}
func TestFormFieldReplaceRejectsUnexpectedFields(t *testing.T) {
	cases := []struct{ name, encoded, field string }{
		{"missing", "a=1", "note"},
		{"duplicate", "note=1&note=2", "note"},
		{"empty", "", "note"},
		{"oversized", "note=" + strings.Repeat("A", 2050), "note"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := FormFieldReplace(contract.Step{Input: "encoded", Parameter: tc.field, Value: "VULNORA_SAFE_TEST"}, map[string]any{"encoded": tc.encoded}, nil, context.Background()); err == nil {
				t.Fatal("expected rejection")
			}
		})
	}
}
