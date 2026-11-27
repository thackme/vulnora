package inputinventory

import (
	"context"
	"fmt"
	"github.com/YOUR_USERNAME/php-assessment/internal/scanner"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestRegistryDispatchGuardsAndExtensibility(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		requests++
		if req.URL.Path == "/page" {
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<form method="GET" action="/echo"><input name="search" type="text"></form>`)
			return
		}
		fmt.Fprint(w, "ok")
	}))
	defer server.Close()
	page := server.URL + "/page"
	form := scanner.ExtractForms(page, `<form method="GET" action="/echo"><input name="search" type="text"></form>`)[0]
	tpl := RequestTemplate{FormID: form.ID, SourcePage: page, Method: "GET", Endpoint: server.URL + "/echo", Parameter: "search", Operation: "test.safe", Enctype: form.Enctype, Decision: "candidate_unverified", Controls: []TemplateControl{{Name: "search", Type: "text", Role: "assessment_input"}}, MissingPrerequisites: []string{"explicit_operator_approval"}}
	bundle := TemplateBundle{Target: server.URL + "/", Mode: "offline_non_executable_request_contracts", Templates: []RequestTemplate{tpl}, Summary: TemplateSummary{Total: 1, CandidateUnverified: 1}}
	registry := NewOperationRegistry()
	called := 0
	if err := registry.Register("test.safe", OperationFunc(func(_ context.Context, _ TemplateBundle, _ OperationRequest) (GETAssessment, error) {
		called++
		return GETAssessment{Operation: "test.safe", Decision: "not_assessed"}, nil
	})); err != nil {
		t.Fatal(err)
	}
	if err := registry.Register("test.safe", OperationFunc(func(_ context.Context, _ TemplateBundle, _ OperationRequest) (GETAssessment, error) {
		return GETAssessment{}, nil
	})); err == nil {
		t.Fatal("duplicate registered")
	}
	request := OperationRequest{Operation: "test.safe", FormID: form.ID, AuthorizeLab: true, Active: true, Timeout: time.Second}
	denied := request
	denied.Active = false
	if _, err := registry.Execute(context.Background(), bundle, denied); err == nil {
		t.Fatal("missing active approval accepted")
	}
	wrong := request
	wrong.Operation = "test.unreviewed"
	if _, err := registry.Execute(context.Background(), bundle, wrong); err == nil {
		t.Fatal("unreviewed operation accepted")
	}
	missing := request
	missing.FormID = "form_0000000000000000"
	if _, err := registry.Execute(context.Background(), bundle, missing); err == nil {
		t.Fatal("unknown form accepted")
	}
	if called != 0 || requests != 0 {
		t.Fatalf("guard made requests or invoked executor: %d %d", called, requests)
	}
	got, err := registry.Execute(context.Background(), bundle, request)
	if err != nil || got.Operation != "test.safe" || called != 1 {
		t.Fatalf("registry dispatch failed: %#v %v", got, err)
	}
	if requests != 0 {
		t.Fatal("dispatcher unexpectedly sent requests")
	}
}

func TestDefaultRegistryUnknownOperationFailsClosed(t *testing.T) {
	r := NewOperationRegistry()
	if err := r.Register("", OperationFunc(func(context.Context, TemplateBundle, OperationRequest) (GETAssessment, error) {
		return GETAssessment{}, nil
	})); err == nil {
		t.Fatal("empty operation registered")
	}
}
