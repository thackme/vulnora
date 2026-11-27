package httpops

import (
	"context"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestFormExtractApprovedActionAndValues(t *testing.T) {
	const token = "SENSITIVE_ONE_TIME_TOKEN_DO_NOT_LOG"
	page := contract.Response{URL: "http://127.0.0.1:8080/view", Status: 200, Headers: http.Header{"Content-Type": []string{"text/html"}}, Body: `<form method="POST" action="/submit"><input name="csrf" type="hidden" value="` + token + `"><input type="hidden" name="mode" value="preview"><input name="note" value="baseline"></form>`}
	out, err := FormExtract(contract.Step{Input: "page", Value: "/submit"}, map[string]any{"page": page}, nil, context.Background())
	if err != nil {
		t.Fatal(err)
	}
	vals, err := url.ParseQuery(out.(string))
	if err != nil {
		t.Fatal(err)
	}
	if vals.Get("csrf") != token || vals.Get("mode") != "preview" || vals.Get("note") != "baseline" {
		t.Fatalf("field loss: %v", vals)
	}
	changed, err := FormFieldReplace(contract.Step{Input: "form", Parameter: "note", Value: "VULNORA_SAFE_TEST_123"}, map[string]any{"form": out}, nil, context.Background())
	if err != nil {
		t.Fatal(err)
	}
	next, _ := url.ParseQuery(changed.(string))
	if next.Get("csrf") != token || next.Get("mode") != "preview" || next.Get("note") != "VULNORA_SAFE_TEST_123" {
		t.Fatal("mutation altered unapproved fields")
	}
}
func TestFormExtractRejectsUnsafeOrAmbiguous(t *testing.T) {
	body := `<form method="POST" action="/submit"><input name="csrf" type="hidden" value="SECRET"><input name="note" value="ok"></form>`
	tests := []struct{ name, body, ctype, action string }{
		{"wrong action", body, "text/html", "/other"},
		{"external action", body, "text/html", "https://other.invalid/submit"},
		{"non-html", body, "text/plain", "/submit"},
		{"duplicates", body + body, "text/html", "/submit"},
		{"duplicate fields", strings.Replace(body, "</form>", `<input name="csrf" value="again"></form>`, 1), "text/html", "/submit"},
		{"unsupported password", strings.Replace(body, "</form>", `<input type="password" name="pw"></form>`, 1), "text/html", "/submit"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			page := contract.Response{URL: "http://127.0.0.1:8080/view", Status: 200, Headers: http.Header{"Content-Type": []string{tc.ctype}}, Body: tc.body}
			if _, err := FormExtract(contract.Step{Input: "page", Value: tc.action}, map[string]any{"page": page}, nil, context.Background()); err == nil {
				t.Fatal("expected rejection")
			}
		})
	}
}
