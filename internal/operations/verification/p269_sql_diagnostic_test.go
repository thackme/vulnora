package verification

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
)

func TestP269SQLGETDiagnosticCalculation(t *testing.T) {
	cases := []struct {
		name             string
		baseline         string
		trueResponse     string
		falseResponse    string
		wantObserved     bool
		wantTrueBaseline bool
		wantFalseDiffers bool
		wantTrueFalse    bool
	}{
		{
			name:             "valid-differential",
			baseline:         "ONE RECORD",
			trueResponse:     "ONE RECORD",
			falseResponse:    "NO RECORDS",
			wantObserved:     true,
			wantTrueBaseline: true,
			wantFalseDiffers: true,
			wantTrueFalse:    true,
		},
		{
			name:             "repeatable-without-baseline-equivalence",
			baseline:         "ONE RECORD",
			trueResponse:     "ONE RECORD PLUS",
			falseResponse:    "NO RECORDS",
			wantObserved:     false,
			wantTrueBaseline: false,
			wantFalseDiffers: true,
			wantTrueFalse:    true,
		},
		{
			name:             "secure-equivalent-controls",
			baseline:         "SAME RESULT",
			trueResponse:     "SAME RESULT",
			falseResponse:    "SAME RESULT",
			wantObserved:     false,
			wantTrueBaseline: true,
			wantFalseDiffers: false,
			wantTrueFalse:    false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			requests := 0

			server := httptest.NewServer(http.HandlerFunc(
				func(w http.ResponseWriter, r *http.Request) {
					requests++

					value := r.URL.Query().Get("id")

					w.Header().Set("Content-Type", "text/html")

					switch value {
					case "1' AND '1'='1":
						_, _ = w.Write([]byte(tc.trueResponse))
					case "1' AND '1'='2":
						_, _ = w.Write([]byte(tc.falseResponse))
					default:
						_, _ = w.Write([]byte(tc.baseline))
					}
				},
			))
			defer server.Close()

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
				ctx context.Context,
				address string,
			) (contract.Response, error) {
				req, err := http.NewRequestWithContext(
					ctx,
					http.MethodGet,
					address,
					nil,
				)
				if err != nil {
					return contract.Response{}, err
				}

				res, err := http.DefaultClient.Do(req)
				if err != nil {
					return contract.Response{}, err
				}
				defer res.Body.Close()

				body, err := io.ReadAll(io.LimitReader(res.Body, 1024*1024))
				if err != nil {
					return contract.Response{}, err
				}

				return contract.Response{
					URL:    address,
					Method: http.MethodGet,
					Status: res.StatusCode,
					Body:   string(body),
				}, nil
			}

			initialURL := server.URL + "/lookup.php?id=1"

			baseline, err := fetch(ctx, initialURL)
			if err != nil {
				t.Fatal(err)
			}

			step := contract.Step{
				Input:     "baseline",
				Parameter: "id",
			}

			values := map[string]any{
				"baseline": baseline,
			}

			result, err := GenericSQLGet(
				step,
				values,
				fetch,
				ctx,
			)
			if err != nil {
				t.Fatal(err)
			}

			observed, ok := result.(bool)
			if !ok {
				t.Fatalf("expected bool, got %T", result)
			}

			if observed != tc.wantObserved {
				t.Fatalf(
					"observed=%v want=%v",
					observed,
					tc.wantObserved,
				)
			}

			if !published {
				t.Fatal("SQL GET diagnostics were not published")
			}

			if diagnostic.Outcome == "inconclusive" {
				t.Fatalf("unexpected inconclusive: %+v", diagnostic)
			}

			if !diagnostic.BaselineStable ||
				!diagnostic.TrueControlsRepeatable ||
				!diagnostic.FalseControlsRepeatable {
				t.Fatalf(
					"stable fixture classified as unstable: %+v",
					diagnostic,
				)
			}

			if diagnostic.DifferentialObserved != tc.wantObserved ||
				diagnostic.TruePreservesBaseline != tc.wantTrueBaseline ||
				diagnostic.FalseDiffersFromBaseline != tc.wantFalseDiffers ||
				diagnostic.RepeatableTrueFalseDifference != tc.wantTrueFalse {
				t.Fatalf(
					"unexpected SQL diagnostics: %+v",
					diagnostic,
				)
			}

			if requests != 6 {
				t.Fatalf(
					"expected six bounded GET requests, got %d",
					requests,
				)
			}

			if diagnostic.RequestsAttempted != 5 {
				t.Fatalf(
					"unexpected control count: %+v",
					diagnostic,
				)
			}

			encoded, err := json.Marshal(diagnostic)
			if err != nil {
				t.Fatal(err)
			}

			if !json.Valid(encoded) {
				t.Fatal("invalid diagnostic JSON")
			}
		})
	}
}
