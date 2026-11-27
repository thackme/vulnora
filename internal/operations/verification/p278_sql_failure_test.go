package verification

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
)

func TestP278SQLControlFailureMetadata(t *testing.T) {
	cases := []struct {
		name       string
		failCall   int
		fail       error
		wantStage  string
		wantClass  string
		wantStatus int
	}{
		{"baseline-redirect", 1, &contract.SQLControlFailure{Kind: "redirect", Status: 302}, "baseline", "redirect", 302},
		{"first-true-redirect", 2, &contract.SQLControlFailure{Kind: "redirect", Status: 302}, "true_first", "redirect", 302},
		{"first-false-forbidden", 3, &contract.SQLControlFailure{Kind: "http_status", Status: 403}, "false_first", "http_status", 403},
		{"second-true-budget", 4, &contract.SQLControlFailure{Kind: "budget"}, "true_second", "budget", 0},
		{"second-false-scope", 5, &contract.SQLControlFailure{Kind: "scope"}, "false_second", "scope", 0},
		{"opaque-error", 2, errors.New("secret_token=do-not-serialize"), "true_first", "transport", 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			var diag contract.SQLGETDiagnostics
			ctx := contract.WithSQLGETSink(context.Background(), func(d contract.SQLGETDiagnostics) { diag = d })
			fetch := func(_ context.Context, address string) (contract.Response, error) {
				calls++
				if calls == tc.failCall {
					return contract.Response{}, tc.fail
				}
				return contract.Response{Method: "GET", URL: address, Status: 200, Body: "stable"}, nil
			}
			_, err := GenericSQLGet(contract.Step{Input: "base", Parameter: "id"}, map[string]any{"base": contract.Response{URL: "http://localhost/query?id=1", Method: "GET", Status: 200, Body: "stable"}}, fetch, ctx)
			if err == nil {
				t.Fatal("expected failure")
			}
			if diag.Outcome != "inconclusive" || diag.DifferentialObserved || diag.FailureStage != tc.wantStage || diag.FailureClass != tc.wantClass || diag.FailureHTTPStatus != tc.wantStatus || diag.RequestsAttempted != tc.failCall {
				t.Fatalf("bad diagnostic: %+v", diag)
			}
			if strings.Contains(diag.Reason, "secret_token") || strings.Contains(diag.Reason, "http://") {
				t.Fatalf("unsafe diagnostic: %s", diag.Reason)
			}
		})
	}
}

func TestP278RegionAdversarialNegativeControls(t *testing.T) {
	rule := SQLRegionRule{Tag: "pre", ReflectionPrefix: `ID:\s*.*?<br\s*/?>`}
	sample := func(body string) SQLRegionSample { return SQLRegionSample{Status: 200, Body: body} }
	page := func(id, value string) SQLRegionSample {
		return sample("<html><pre>ID: " + id + "<br/>" + value + "</pre></html>")
	}
	base := page("1", "First name: admin")
	truth := page("1' AND '1'='1", "First name: admin")
	falseEmpty := sample("<html>No records</html>")
	tests := []struct {
		name                                       string
		base, base2, truth, truth2, false1, false2 SQLRegionSample
		want                                       string
	}{
		{"normal-positive", base, base, truth, truth, falseEmpty, falseEmpty, "observed"},
		{"all-controls-equivalent", base, base, truth, truth, page("false", "First name: admin"), page("false", "First name: admin"), "not_observed"},
		{"reflection-only-content-difference", base, base, page("true", "First name: true"), page("true", "First name: true"), page("false", "First name: false"), page("false", "First name: false"), "not_observed"},
		{"unstable-baseline", base, page("1", "First name: change"), truth, truth, falseEmpty, falseEmpty, "inconclusive"},
		{"unstable-true", base, base, truth, page("true", "First name: change"), falseEmpty, falseEmpty, "inconclusive"},
		{"unstable-false", base, base, truth, truth, falseEmpty, page("false", "First name: admin"), "inconclusive"},
		{"missing-true", base, base, falseEmpty, falseEmpty, falseEmpty, falseEmpty, "inconclusive"},
		{"login-form", base, base, sample(`<html><input type="password"></html>`), truth, falseEmpty, falseEmpty, "inconclusive"},
		{"redirect", base, base, truth, truth, SQLRegionSample{Status: 302, Body: "redirect"}, falseEmpty, "inconclusive"},
		{"empty-region", base, base, truth, truth, sample("<pre></pre>"), sample("<pre></pre>"), "inconclusive"},
		{"missing-reflection-prefix", base, base, sample("<pre>First name: admin</pre>"), truth, falseEmpty, falseEmpty, "inconclusive"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := CompareSQLRegions(rule, tc.base, tc.base2, tc.truth, tc.truth2, tc.false1, tc.false2)
			if r.Outcome != tc.want || r.DifferentialObserved != (tc.want == "observed") {
				t.Fatalf("unexpected: %+v", r)
			}
		})
	}
}
