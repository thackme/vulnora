package httpops

import (
	"context"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"net/http"
	"strings"
	"testing"
)

func TestFormGetURLPortableSubmit(t *testing.T) {
	step := contract.Step{Input: "page", Parameter: "record", Value: "Lookup"}
	resp := contract.Response{Method: "GET", URL: "http://127.0.0.1/lookup/", Status: 200, Headers: http.Header{"Content-Type": []string{"text/html"}}, Body: `<form method="GET" action="./"><input name="record"><input type="submit" name="Lookup" value="Find"></form>`}
	url, err := FormGetURL(step, map[string]any{"page": resp}, nil, context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got := url.(string)
	if !strings.Contains(got, "Lookup=Find") || !strings.Contains(got, "record=1") {
		t.Fatalf("wrong binding %q", got)
	}
	step.Value = "Submit"
	if _, err = FormGetURL(step, map[string]any{"page": resp}, nil, context.Background()); err == nil {
		t.Fatal("missing named submit control must fail")
	}
	step.Value = "Lookup"
	resp.Body += resp.Body
	if _, err = FormGetURL(step, map[string]any{"page": resp}, nil, context.Background()); err == nil {
		t.Fatal("ambiguous forms must fail")
	}
}
