package workflow

import (
	"context"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"strings"
	"testing"
	"time"
)

func TestTimeoutDecisionReportedEvenWhenInconclusive(t *testing.T) {
	d := Definition{ID: "timeout-demo", Name: "Timeout demo", Kind: "observation", Steps: []Step{
		{Use: "http.request", Method: "GET", Path: "./protected", SaveAs: "before"},
		{Use: "http.request", Method: "GET", Path: "./protected", SaveAs: "after"},
		{Use: "response.session_timeout_outcome", Input: "after", Baseline: "before", Value: "MARKER", Mode: "idle", Seconds: 2, SaveAs: "decision"},
	}, Result: Result{ConfirmedWhen: "decision", Status: "observed"}}
	now := time.Now()
	i := 0
	reg := DefaultRegistry()
	reg["http.request"] = func(_ Step, _ map[string]any, _ Fetch, _ context.Context) (any, error) {
		i++
		return contract.Response{URL: "http://localhost/protected", Status: 401, AuthContext: "authenticated", ObservedAt: now.Add(time.Duration(i) * time.Second)}, nil
	}
	out, err := Execute(context.Background(), d, reg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if out == nil || len(out.EvidenceRecords) != 1 || out.EvidenceRecords[0].TimeoutReason != "precondition_not_met" {
		t.Fatalf("missing inconclusive evidence: %#v", out)
	}
	d.Kind = "vulnerability"
	d.Result.Status = "potential"
	_, err = Execute(context.Background(), d, reg, nil)
	if err == nil || !strings.Contains(err.Error(), "cannot directly create") {
		t.Fatalf("expected rejection, got %v", err)
	}
}
func TestWaitBoundedByValidator(t *testing.T) {
	d := Definition{ID: "bad-wait", Name: "Bad wait", Kind: "observation", Steps: []Step{{Use: "time.wait", Seconds: 16, SaveAs: "wait"}}, Result: Result{ConfirmedWhen: "wait", Status: "observed"}}
	if err := d.Validate(DefaultRegistry()); err == nil {
		t.Fatal("unbounded wait permitted")
	}
}
