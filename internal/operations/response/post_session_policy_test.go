package response

import (
	"context"
	"net/http"
	"testing"

	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
)

func TestPostSessionPolicyControls(t *testing.T) {
	marker := "VULNORA_POST_MARKER_2026"
	mk := func(status int, body string) contract.Response {
		return contract.Response{URL: "http://127.0.0.1:8080/verification/post/", Method: "POST", Status: status, Body: body, AuthContext: "workflow_session", Headers: make(http.Header)}
	}
	step := contract.Step{Input: "probe", Baseline: "baseline", TestedProof: "denied", Value: marker}
	values := map[string]any{"baseline": mk(200, "Accepted demonstration: VULNORA_POST_BASE"), "probe": mk(200, "Accepted demonstration: "+marker), "denied": mk(403, "CSRF token rejected")}
	got, err := PostSessionPolicy(step, values, nil, context.Background())
	if err != nil || got != true {
		t.Fatalf("expected observed, got %v %v", got, err)
	}
	fail := []struct {
		name     string
		response contract.Response
		field    string
	}{
		{"negative accepted", mk(200, "CSRF token rejected"), "denied"},
		{"missing reflection", mk(200, "unexpected response"), "probe"},
		{"not session", contract.Response{URL: "http://127.0.0.1:8080/verification/post/", Method: "POST", Status: 200, Body: marker}, "probe"},
		{"cross endpoint", contract.Response{URL: "http://127.0.0.1:8080/other/", Method: "POST", Status: 403, Body: "CSRF token rejected", AuthContext: "workflow_session"}, "denied"},
	}
	for _, c := range fail {
		t.Run(c.name, func(t *testing.T) {
			v := map[string]any{}
			for k, x := range values {
				v[k] = x
			}
			v[c.field] = c.response
			g, e := PostSessionPolicy(step, v, nil, context.Background())
			if e != nil || g != false {
				t.Fatalf("expected false; got %v %v", g, e)
			}
		})
	}
}
