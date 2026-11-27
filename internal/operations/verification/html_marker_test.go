package verification

import (
	"context"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"net/http"
	"testing"
)

func TestHTMLMarkerConservative(t *testing.T) {
	s := contract.Step{Input: "page", Value: "Application Health: Healthy"}
	mk := func(status int, contentType, body string) map[string]any {
		return map[string]any{"page": contract.Response{Status: status, Method: "GET", URL: "http://127.0.0.1:8080/status", Headers: http.Header{"Content-Type": []string{contentType}}, Body: body}}
	}
	cases := []struct {
		status    int
		typ, body string
		want      bool
		fail      bool
	}{
		{200, "text/html", "<p>Application Health: Healthy</p>", true, false},
		{200, "text/html", "<p>Application Health: Failed</p>", false, false},
		{200, "text/html", "<title>Login</title><p>Application Health: Healthy</p>", false, true},
		{302, "text/html", "Application Health: Healthy", false, true},
		{200, "application/json", "Application Health: Healthy", false, true},
	}
	for _, tc := range cases {
		v, err := HTMLMarker(s, mk(tc.status, tc.typ, tc.body), nil, context.Background())
		if (err != nil) != tc.fail {
			t.Fatalf("unexpected error for %q: %v", tc.body, err)
		}
		if !tc.fail && v.(bool) != tc.want {
			t.Fatalf("unexpected marker result: %v", v)
		}
	}
}
