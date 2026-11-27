package workflow

import (
	"context"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"testing"
)

func TestV017PolicyOutcomeCannotConfirmVulnerability(t *testing.T) {
	d := Definition{ID: "policy", Name: "policy", Kind: "observation", Steps: []Step{
		{Use: "http.request", Method: "GET", Path: "./resource", AuthContext: "analyst", SaveAs: "reference"},
		{Use: "http.request", Method: "GET", Path: "./resource", AuthContext: "viewer", SaveAs: "lower"},
		{Use: "response.authorization_decision", Input: "lower", Baseline: "reference", ExpectedAccess: "deny", Value: "secret", DenyMarker: "DENIED", SaveAs: "decision"},
		{Use: "response.policy_outcome_is", Input: "decision", Value: "violation_candidate", SaveAs: "match"},
	}, Result: Result{ConfirmedWhen: "match", Status: "observed"}}
	if err := d.Validate(DefaultRegistry()); err != nil {
		t.Fatal(err)
	}
	d.Kind = "vulnerability"
	d.Result.Status = "confirmed"
	if err := d.Validate(DefaultRegistry()); err == nil {
		t.Fatal("policy outcome must not confirm vulnerability")
	}
	d.Kind = "observation"
	d.Result.Status = "observed"
	d.Steps[2].ExpectedAccess = "unknown"
	if err := d.Validate(DefaultRegistry()); err == nil {
		t.Fatal("unknown expected access accepted")
	}
	d.Steps[2].ExpectedAccess = "deny"
	d.Steps[3].Value = "random"
	if err := d.Validate(DefaultRegistry()); err == nil {
		t.Fatal("unknown policy outcome accepted")
	}
}

func TestV017PolicyEvidenceNoRawBody(t *testing.T) {
	d := Definition{ID: "candidate", Name: "Policy candidate", Kind: "observation", Steps: []Step{
		{Use: "http.request", Method: "GET", Path: "./resource", AuthContext: "analyst", SaveAs: "reference"},
		{Use: "http.request", Method: "GET", Path: "./resource", AuthContext: "viewer", SaveAs: "tested"},
		{Use: "response.authorization_decision", Input: "tested", Baseline: "reference", ExpectedAccess: "deny", Value: "protected:SAFE", DenyMarker: "DENIED", SaveAs: "decision"},
		{Use: "response.policy_outcome_is", Input: "decision", Value: "violation_candidate", SaveAs: "matched"},
	}, Result: Result{ConfirmedWhen: "matched", Status: "observed"}}
	ctx := contract.WithRequestFetch(context.Background(), func(_ context.Context, r contract.Request) (contract.Response, error) {
		return contract.Response{URL: "http://example.test/resource", AuthContext: r.AuthContext, Status: 200, Method: "GET", Body: "protected:SAFE"}, nil
	})
	fetch := func(_ context.Context, u string) (Response, error) { return Response{}, nil }
	// Request helpers require URLs resolvable by scanner, so call directly with a simulated registry.
	reg := DefaultRegistry()
	reg["http.request"] = func(s Step, _ map[string]any, _ Fetch, _ context.Context) (any, error) {
		return contract.Response{URL: "http://example.test/resource", AuthContext: s.AuthContext, Method: "GET", Status: 200, Body: "protected:SAFE"}, nil
	}
	got, err := Execute(ctx, d, reg, fetch)
	if err != nil || got == nil {
		t.Fatalf("got=%v err=%v", got, err)
	}
	if got.Status != "observed" || len(got.EvidenceRecords) == 0 {
		t.Fatal("missing observation evidence")
	}
	last := got.EvidenceRecords[len(got.EvidenceRecords)-1]
	if last.PolicyOutcome != "violation_candidate" || last.ExpectedAccess != "deny" || last.TestedContext != "viewer" || last.ReferenceContext != "analyst" || last.HTTPStatus != 200 || len(last.BodySHA256) != 64 {
		t.Fatalf("incorrect policy evidence: %+v", last)
	}
}
