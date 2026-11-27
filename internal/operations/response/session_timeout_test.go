package response

import (
	"context"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"net/http"
	"testing"
	"time"
)

func TestTimeoutOutcomes(t *testing.T) {
	start := time.Now()
	before := contract.Response{URL: "http://localhost/protected", Status: 200, Body: "SECRET", AuthContext: "authenticated", ObservedAt: start}
	after := before
	after.ObservedAt = start.Add(3 * time.Second)
	after.Status = 401
	after.Body = "ACCESS_DENIED"
	cases := []struct {
		name          string
		before, after contract.Response
		seconds       int
		want          string
		reason        string
	}{
		{"server side denial", before, after, 2, "secure", "server_denied_after_policy_interval"},
		{"still accessible", before, func() contract.Response { v := after; v.Status = 200; v.Body = "SECRET"; return v }(), 2, "violation_candidate", "protected_content_remains_accessible"},
		{"precondition absent", func() contract.Response { v := before; v.Status = 401; return v }(), after, 2, "inconclusive", "precondition_not_met"},
		{"insufficient elapsed", before, func() contract.Response { v := after; v.ObservedAt = start.Add(time.Second); return v }(), 2, "inconclusive", "insufficient_elapsed_time"},
		{"missing clock", before, func() contract.Response { v := after; v.ObservedAt = time.Time{}; return v }(), 2, "inconclusive", "insufficient_elapsed_time"},
		{"context mismatch", before, func() contract.Response { v := after; v.AuthContext = "viewer"; return v }(), 2, "inconclusive", "context_mismatch"},
		{"status 200 login page", before, func() contract.Response { v := after; v.Status = 200; v.Body = "Please login"; return v }(), 2, "inconclusive", "ambiguous_after_response"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v, err := SessionTimeoutOutcome(contract.Step{Input: "after", Baseline: "before", Seconds: tc.seconds, Mode: "idle", Value: "SECRET"}, map[string]any{"before": tc.before, "after": tc.after}, nil, context.Background())
			if err != nil {
				t.Fatal(err)
			}
			d := v.(contract.TimeoutDecision)
			if d.Outcome != tc.want || d.Reason != tc.reason {
				t.Fatalf("got %+v, expected %s %s", d, tc.want, tc.reason)
			}
		})
	}
}
func TestAbsoluteTimeoutRequiresIntermediateActivity(t *testing.T) {
	start := time.Now()
	before := contract.Response{URL: "http://localhost/protected", Status: 200, Body: "SECRET", AuthContext: "authenticated", ObservedAt: start}
	activity := before
	activity.ObservedAt = start.Add(2 * time.Second)
	after := before
	after.Status = 401
	after.Body = "ACCESS_DENIED"
	after.ObservedAt = start.Add(4 * time.Second)
	step := contract.Step{Input: "after", Baseline: "before", TestedProof: "activity", Mode: "absolute", Seconds: 4, Value: "SECRET"}
	v, err := SessionTimeoutOutcome(step, map[string]any{"before": before, "after": after, "activity": activity}, nil, context.Background())
	if err != nil || v.(contract.TimeoutDecision).Outcome != "secure" {
		t.Fatalf("got %v, %v", v, err)
	}
	activity.Status = http.StatusUnauthorized
	v, _ = SessionTimeoutOutcome(step, map[string]any{"before": before, "after": after, "activity": activity}, nil, context.Background())
	if v.(contract.TimeoutDecision).Outcome != "inconclusive" {
		t.Fatalf("invalid intermediate activity accepted: %+v", v)
	}
}
func TestWaitCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := Wait(contract.Step{Seconds: 2}, nil, nil, ctx)
	if err == nil {
		t.Fatal("expected cancellation")
	}
}
