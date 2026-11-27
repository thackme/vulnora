package verification

import (
	"context"
	"net/url"
	"testing"

	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
)

func TestP274BConfiguredSQLRegionOperator(t *testing.T) {
	for _, tc := range []struct {
		name      string
		falseHTML string
		observed  bool
	}{
		{
			name:      "repeatable-result-differential",
			falseHTML: "<html><div>No matching records</div></html>",
			observed:  true,
		},
		{
			name:      "secure-equivalent-results",
			falseHTML: "<html><pre>ID: control<br/>First name: admin</pre></html>",
			observed:  false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const baselineHTML = "<html><pre>ID: 1<br/>First name: admin</pre></html>"
			const trueHTML = "<html><pre>ID: control<br/>First name: admin</pre></html>"

			calls := 0
			var diagnostic contract.SQLGETDiagnostics
			published := false

			ctx := contract.WithSQLGETSink(
				context.Background(),
				func(d contract.SQLGETDiagnostics) {
					diagnostic = d
					published = true
				},
			)

			fetch := func(
				_ context.Context,
				address string,
			) (contract.Response, error) {
				calls++

				u, err := url.Parse(address)
				if err != nil {
					return contract.Response{}, err
				}

				body := baselineHTML
				switch u.Query().Get("id") {
				case "1' AND '1'='1":
					body = trueHTML
				case "1' AND '1'='2":
					body = tc.falseHTML
				}

				return contract.Response{
					URL:    address,
					Method: "GET",
					Status: 200,
					Body:   body,
				}, nil
			}

			baseline := contract.Response{
				URL:    "http://localhost/lookup?id=1",
				Method: "GET",
				Status: 200,
				Body:   baselineHTML,
			}

			step := contract.Step{
				Input:            "baseline",
				Parameter:        "id",
				RegionTag:        "pre",
				ReflectionPrefix: `ID:\s*.*?<br\s*/?>`,
			}

			result, err := GenericSQLGet(
				step,
				map[string]any{"baseline": baseline},
				fetch,
				ctx,
			)

			if err != nil {
				t.Fatal(err)
			}

			observed, ok := result.(bool)
			if !ok || observed != tc.observed {
				t.Fatalf("result=%v, expected=%v", result, tc.observed)
			}

			if !published {
				t.Fatal("diagnostics not published")
			}

			if calls != 5 || diagnostic.RequestsAttempted != 5 {
				t.Fatalf("expected five bounded controls, got calls=%d, diagnostic=%+v",
					calls, diagnostic)
			}

			if diagnostic.DifferentialObserved != tc.observed {
				t.Fatalf("unexpected diagnostic outcome: %+v", diagnostic)
			}

			if !diagnostic.BaselineStable ||
				!diagnostic.TrueControlsRepeatable ||
				!diagnostic.FalseControlsRepeatable {
				t.Fatalf("stable controls incorrectly classified: %+v", diagnostic)
			}

			if tc.observed && diagnostic.Outcome != "observed" {
				t.Fatalf("expected observed outcome: %+v", diagnostic)
			}

			if !tc.observed && diagnostic.Outcome != "not_observed" {
				t.Fatalf("expected not_observed outcome: %+v", diagnostic)
			}
		})
	}
}
