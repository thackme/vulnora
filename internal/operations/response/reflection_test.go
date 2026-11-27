package response

import (
	"context"
	"net/http"
	"testing"

	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
)

func TestReflectionNewChecksBaselineInputAndContentType(t *testing.T) {
	marker := "VULNORA_REFLECTION_PROBE_2026_ABC"
	baseline := contract.Response{URL: "http://127.0.0.1/reflect.php", Status: 200, Headers: http.Header{"Content-Type": []string{"text/html"}}, Body: "plain"}
	probe := contract.Response{URL: "http://127.0.0.1/reflect.php?q=" + marker, Status: 200, Headers: http.Header{"Content-Type": []string{"text/html"}}, Body: "hello " + marker}
	s := contract.Step{Input: "probe", Baseline: "baseline", Value: marker}
	cases := []struct {
		name       string
		base, test contract.Response
		want       bool
	}{
		{"marker newly reflected", baseline, probe, true},
		{"marker already in baseline", func() contract.Response { r := baseline; r.Body = marker; return r }(), probe, false},
		{"not reflected", baseline, func() contract.Response { r := probe; r.Body = "no reflection"; return r }(), false},
		{"not submitted", baseline, func() contract.Response { r := probe; r.URL = "http://127.0.0.1/reflect.php?q=other"; return r }(), false},
		{"different path", baseline, func() contract.Response { r := probe; r.URL = "http://127.0.0.1/other.php?q=" + marker; return r }(), false},
		{"error status", baseline, func() contract.Response { r := probe; r.Status = 500; return r }(), false},
		{"binary content", baseline, func() contract.Response {
			r := probe
			r.Headers = http.Header{"Content-Type": []string{"application/octet-stream"}}
			return r
		}(), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, e := ReflectionNew(s, map[string]any{"baseline": tc.base, "probe": tc.test}, nil, context.Background())
			if e != nil || got != tc.want {
				t.Fatalf("got %v error %v want %v", got, e, tc.want)
			}
		})
	}
}
