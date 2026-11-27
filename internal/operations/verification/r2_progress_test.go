package verification

import (
	"context"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestR2SessionProgressRequiresAuthorization(t *testing.T) {
	if _, err := R2SessionProgress(contract.Step{Use: "verify.r2_session_progress", Value: "config_probe"}, nil, nil, context.Background()); err == nil {
		t.Fatal("accepted unapproved multipart request")
	}
}
func TestR2SessionProgressControlClassification(t *testing.T) {
	for _, tc := range []struct {
		enabled, outcome string
		observed         bool
	}{{"1", "observed", true}, {"0", "not_observed", false}} {
		t.Run(tc.outcome, func(t *testing.T) {
			hits := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits++
				if r.URL.Path != "/r2-session-progress.php" || r.Method != "POST" || r.Header.Get("Cookie") != "" {
					t.Error("unsafe request")
				}
				if err := r.ParseMultipartForm(4096); err != nil {
					t.Fatal(err)
				}
				w.Header().Set("X-Vulnora-R2-Fixture", "1")
				w.Header().Set("X-Vulnora-R2-Multipart", "received")
				w.Header().Set("X-Vulnora-R2-Progress-Enabled", tc.enabled)
				w.WriteHeader(http.StatusOK)
			}))
			defer server.Close()
			var d contract.R2ProgressDiagnostic
			ctx := contract.WithR2ProgressSettings(context.Background(), contract.R2ProgressSettings{URL: server.URL + "/r2-session-progress.php", Approved: true})
			ctx = contract.WithR2ProgressSink(ctx, func(v contract.R2ProgressDiagnostic) { d = v })
			value, err := R2SessionProgress(contract.Step{Use: "verify.r2_session_progress", Value: "config_probe"}, nil, nil, ctx)
			if err != nil || value != tc.observed || d.Outcome != tc.outcome || d.Requests != 1 || hits != 1 {
				t.Fatalf("value=%v diagnostic=%+v hits=%d err=%v", value, d, hits, err)
			}
		})
	}
}
