package verification

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
)

func TestP280BoundedFalseHTTP404(t *testing.T) {
	cases := []struct {
		name        string
		falseStatus int
		falseBodies []string
		truthBody   string
		wantOutcome string
		wantCalls   int
	}{
		{"repeatable-404-observation", 404, []string{"not found", "not found"}, "baseline", "observed", 5},
		{"status-500-rejected", 500, []string{"server error"}, "baseline", "inconclusive", 3},
		{"non-repeatable-404", 404, []string{"not found A", "not found B"}, "baseline", "inconclusive", 5},
		{"true-not-baseline", 404, []string{"not found", "not found"}, "different app result", "not_observed", 5},
		{"password-page-404-rejected", 404, []string{`<input type="password">`}, "baseline", "inconclusive", 3},
		{"false-success-no-observation", 200, []string{"baseline", "baseline"}, "baseline", "inconclusive", 5},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			calls, falseCalls := 0, 0
			var d contract.SQLGETDiagnostics
			ctx := contract.WithSQLGETSink(context.Background(), func(v contract.SQLGETDiagnostics) { d = v })
			fetch := func(_ context.Context, addr string) (contract.Response, error) {
				calls++
				u, err := url.Parse(addr)
				if err != nil {
					return contract.Response{}, err
				}
				status, body := 200, "baseline"
				switch u.Query().Get("id") {
				case "1' AND '1'='1":
					body = tc.truthBody
				case "1' AND '1'='2":
					status = tc.falseStatus
					index := falseCalls
					if index >= len(tc.falseBodies) {
						index = len(tc.falseBodies) - 1
					}
					body = tc.falseBodies[index]
					falseCalls++
				case "1":
				default:
					return contract.Response{}, fmt.Errorf("unexpected input")
				}
				return contract.Response{Method: "GET", URL: addr, Status: status, Body: body}, nil
			}
			_, err := GenericSQLGet(contract.Step{Input: "baseline", Parameter: "id", FalseHTTPStatus: 404}, map[string]any{"baseline": contract.Response{Method: "GET", URL: "http://localhost/app?id=1", Status: 200, Body: "baseline"}}, fetch, ctx)
			if calls != tc.wantCalls {
				t.Fatalf("calls %d, want %d", calls, tc.wantCalls)
			}
			if d.Outcome != tc.wantOutcome {
				t.Fatalf("outcome %s, want %s: %+v err=%v", d.Outcome, tc.wantOutcome, d, err)
			}
			if d.DifferentialObserved != (tc.wantOutcome == "observed") {
				t.Fatalf("bad observation %+v", d)
			}
			if tc.wantOutcome == "observed" && (!strings.Contains(d.Reason, "unverified") || len(d.ControlHTTPStatuses) != 5 || d.ControlHTTPStatuses[2] != 404 || d.ControlHTTPStatuses[4] != 404) {
				t.Fatalf("insufficient evidence %+v", d)
			}
		})
	}
}

func TestP280RejectUnsupportedModes(t *testing.T) {
	for _, s := range []contract.Step{{Input: "baseline", Parameter: "id", FalseHTTPStatus: 500}, {Input: "baseline", Parameter: "id", FalseHTTPStatus: 404, RegionTag: "pre"}} {
		_, err := GenericSQLGet(s, nil, nil, context.Background())
		if err == nil {
			t.Fatalf("accepted unsafe configuration: %+v", s)
		}
	}
}
