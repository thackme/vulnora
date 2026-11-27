package workflow

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

func TestEvidenceV010BodyFreeAndVerified(t *testing.T) {
	d := Definition{
		ID: "test-fi", Name: "Controlled test", Provides: "controlled_file_read", ForEach: "file_parameter",
		Steps: []Step{
			{Use: "http.get", Path: "@candidate", SaveAs: "base"},
			{Use: "http.parameter_replace", Input: "base", Parameter: "@parameter", Value: "@fi_canary", SaveAs: "candidate"},
			{Use: "http.get", Input: "candidate", SaveAs: "probe"},
			{Use: "response.compare", Input: "probe", Baseline: "base", SaveAs: "changed"},
			{Use: "verify.canary", Input: "probe", Baseline: "base", Value: "@fi_marker", SaveAs: "verified"},
		}, Result: Result{ConfirmedWhen: "verified", Status: "confirmed"},
	}
	marker := "VULNORA_CANARY_SAFE_2026_ABC"
	fetch := func(_ context.Context, u string) (Response, error) {
		body := "baseline secret cookie=abc"
		if strings.Contains(u, "canary.txt") {
			body = "probe " + marker
		}
		return Response{URL: u, Status: 200, Headers: http.Header{}, Body: body}, nil
	}
	f, err := ExecuteBound(context.Background(), d, DefaultRegistry(), fetch, Bindings{Candidate: "http://127.0.0.1:8080/fi/?page=default.php", Parameter: "page", Canary: "canary.txt", Marker: marker})
	if err != nil || f == nil || len(f.EvidenceRecords) != 2 {
		t.Fatalf("bad evidence: %+v %v", f, err)
	}
	for _, e := range f.EvidenceRecords {
		if len(e.BodySHA256) != 64 || len(e.BaselineBodySHA256) != 64 || e.HTTPStatus != 200 || e.BaselineStatus != 200 {
			t.Fatalf("incomplete evidence: %+v", e)
		}
		if strings.Contains(e.BodySHA256, "secret") || strings.Contains(e.Observation, "cookie") || strings.Contains(e.Observation, marker) {
			t.Fatalf("sensitive data persisted: %+v", e)
		}
	}
	// Negative case: marker already in the baseline cannot grant a capability.
	fetchNoProof := func(_ context.Context, u string) (Response, error) {
		return Response{URL: u, Status: 200, Body: marker}, nil
	}
	noFinding, err := ExecuteBound(context.Background(), d, DefaultRegistry(), fetchNoProof, Bindings{Candidate: "http://127.0.0.1:8080/fi/?page=default.php", Parameter: "page", Canary: "canary.txt", Marker: marker})
	if err != nil || noFinding != nil {
		t.Fatalf("false confirmation: %+v %v", noFinding, err)
	}
}
func TestV010RejectsInvalidOperations(t *testing.T) {
	cases := []Step{{Use: "http.parameter_remove", Input: "missing", Parameter: "page", SaveAs: "bad"}, {Use: "response.header_exists", Input: "missing", Header: "A", SaveAs: "bad"}}
	for _, s := range cases {
		d := Definition{ID: "x", Name: "x", Steps: []Step{s}, Result: Result{ConfirmedWhen: "bad", Status: "potential"}}
		if err := d.Validate(DefaultRegistry()); err == nil {
			t.Fatalf("accepted invalid step %+v", s)
		}
	}
}
