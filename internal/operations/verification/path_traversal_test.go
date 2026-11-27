package verification

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
)

func TestTraversalCanaryControlled(t *testing.T) {
	marker := "VULNORA_OWNED_FILE_MARKER_94"
	for _, tc := range []struct {
		name     string
		enabled  bool
		expected bool
	}{
		{"relative_canary_read", true, true},
		{"safe_rejects_parent", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				val := r.URL.Query().Get("file")
				if val == "canary.txt" || (tc.enabled && val == "../canary.txt") {
					_, _ = w.Write([]byte(marker))
					return
				}
				_, _ = w.Write([]byte("ordinary page"))
			}))
			defer server.Close()
			call := func(ctx context.Context, address string) (contract.Response, error) {
				resp, err := http.Get(address)
				if err != nil {
					return contract.Response{}, err
				}
				defer resp.Body.Close()
				data := make([]byte, 2048)
				n, _ := resp.Body.Read(data)
				return contract.Response{URL: address, Method: "GET", Status: resp.StatusCode, Body: string(data[:n])}, nil
			}
			baseURL := server.URL + "/view.php?file=welcome.txt"
			directURL := server.URL + "/view.php?file=canary.txt"
			base, _ := call(context.Background(), baseURL)
			direct, _ := call(context.Background(), directURL)
			result, err := TraversalCanary(contract.Step{Input: "baseline", Baseline: "direct", Parameter: "file", Value: marker}, map[string]any{"baseline": base, "direct": direct}, call, context.Background())
			if err != nil || result != tc.expected {
				t.Fatalf("result=%v err=%v", result, err)
			}
		})
	}
}
func TestTraversalCanaryRejectsUnownedAndReflection(t *testing.T) {
	marker := "VULNORA_OWNED_FILE_MARKER_94"
	fetch := func(_ context.Context, address string) (contract.Response, error) {
		return contract.Response{URL: address, Method: "GET", Status: 200, Body: marker}, nil
	}
	base := contract.Response{URL: "http://localhost/view.php?file=welcome", Method: "GET", Status: 200, Body: "regular"}
	direct := contract.Response{URL: "http://localhost/view.php?file=../etc/passwd", Method: "GET", Status: 200, Body: marker}
	out, err := TraversalCanary(contract.Step{Input: "a", Baseline: "b", Parameter: "file", Value: marker}, map[string]any{"a": base, "b": direct}, fetch, context.Background())
	if err != nil || out != false {
		t.Fatalf("unowned path accepted: %v %v", out, err)
	}
	parsed, _ := url.Parse(direct.URL)
	q := parsed.Query()
	q.Set("file", "canary.txt")
	parsed.RawQuery = q.Encode()
	direct.URL = parsed.String()
	base.Body = marker
	out, err = TraversalCanary(contract.Step{Input: "a", Baseline: "b", Parameter: "file", Value: marker}, map[string]any{"a": base, "b": direct}, fetch, context.Background())
	if err != nil || out != false {
		t.Fatalf("baseline reflection accepted: %v %v", out, err)
	}
	if safeTraversalCanary(strings.Repeat("a", 170)) || safeTraversalCanary("nested/../secret") || !safeTraversalCanary("folder/canary.txt") {
		t.Fatal("canary validation failed")
	}
}
