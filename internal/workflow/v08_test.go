package workflow

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

func TestPHPAnalysisOperations(t *testing.T) {
	reg := DefaultRegistry()
	fetch := func(_ context.Context, path string) (Response, error) {
		return Response{URL: "http://127.0.0.1/", Status: 200, Headers: http.Header{"X-Powered-By": []string{"PHP/8.5.12"}}, Body: "Warning: include(test.php): Failed to open stream in C:\\lab\\index.php on line 12"}, nil
	}
	tests := []struct {
		operation string
		status    int
	}{{"php.error_detect", 0}, {"php.version_disclosed", 0}, {"response.status_is", 200}}
	for _, tc := range tests {
		d := Definition{ID: "test", Name: "test", Steps: []Step{{Use: "http.get", Path: "/", SaveAs: "page"}, {Use: tc.operation, Input: "page", SaveAs: "matched", Status: tc.status}}, Result: Result{ConfirmedWhen: "matched", Status: "potential"}}
		finding, err := Execute(context.Background(), d, reg, fetch)
		if err != nil || finding == nil {
			t.Fatalf("%s: finding=%v err=%v", tc.operation, finding, err)
		}
		if len(finding.EvidenceRecords) != 1 {
			t.Errorf("%s expected one evidence record, got %d", tc.operation, len(finding.EvidenceRecords))
		}
	}
}

func TestVerifiedCapabilitiesOnly(t *testing.T) {
	reg := DefaultRegistry()
	fetch := func(_ context.Context, _ string) (Response, error) {
		return Response{URL: "http://127.0.0.1/", Status: 200, Headers: http.Header{"X-Powered-By": []string{"PHP/8.5.12"}}}, nil
	}
	d := Definition{ID: "disclosure", Name: "disclosure", Provides: "controlled_file_read", Steps: []Step{{Use: "http.get", Path: "/", SaveAs: "page"}, {Use: "php.version_disclosed", Input: "page", SaveAs: "matched"}}, Result: Result{ConfirmedWhen: "matched", Status: "potential"}}
	_, err := Execute(context.Background(), d, reg, fetch)
	if err == nil {
		t.Fatal("potential workflow must not declare capabilities")
	}
	d.Result.Status = "confirmed"
	_, err = Execute(context.Background(), d, reg, fetch)
	if err == nil {
		t.Fatal("unverified observation must not provide a capability")
	}
	d.Provides = ""
	f, err := Execute(context.Background(), d, reg, fetch)
	if err != nil || f == nil || len(f.Provides) != 0 {
		t.Fatalf("non-capability disclosure: %v %v", f, err)
	}
}

func TestPHPErrorNegative(t *testing.T) {
	reg := DefaultRegistry()
	op := reg["php.error_detect"]
	for _, body := range []string{"Normal page. Warning: something happened", "Not Found: PHP Version", ""} {
		r, err := op(Step{Input: "page"}, map[string]any{"page": Response{Status: 200, Body: body}}, nil, context.Background())
		if err != nil || r != false {
			t.Fatalf("false positive on %q: %v %v", body, r, err)
		}
	}
	if strings.Contains("PHP Version", "PHP/8") {
		t.Fatal("bad fixture")
	}
}
