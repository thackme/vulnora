package response

import (
	"context"
	"fmt"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"net/http"
	"strings"
	"time"
)

// Wait is explicitly bounded and cancellable. Workflows cannot schedule unbounded sleep.
func Wait(s contract.Step, _ map[string]any, _ contract.Fetch, ctx context.Context) (any, error) {
	if s.Seconds < 1 || s.Seconds > 15 {
		return nil, fmt.Errorf("wait must be 1-15 seconds")
	}
	timer := time.NewTimer(time.Duration(s.Seconds) * time.Second)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// SessionTimeoutOutcome assesses server-side access after measured elapsed time.
// A previously denied session, missing measurement, dynamic/login content or
// insufficient elapsed time is inconclusive, NOT secure.
func SessionTimeoutOutcome(s contract.Step, values map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	before, ok := values[s.Baseline].(contract.Response)
	if !ok {
		return nil, fmt.Errorf("baseline response required")
	}
	after, ok := values[s.Input].(contract.Response)
	if !ok {
		return nil, fmt.Errorf("after response required")
	}
	d := contract.TimeoutDecision{Outcome: "inconclusive", Mode: s.Mode, PolicySeconds: s.Seconds, BeforeStatus: before.Status, AfterStatus: after.Status, ResourceURL: before.URL, AuthContext: before.AuthContext}
	if !before.ObservedAt.IsZero() && !after.ObservedAt.IsZero() {
		d.ElapsedSeconds = after.ObservedAt.Sub(before.ObservedAt).Seconds()
	}
	switch {
	case s.Mode != "idle" && s.Mode != "absolute":
		d.Reason = "invalid_mode"
	case s.Seconds < 1:
		d.Reason = "invalid_policy"
	case before.URL == "" || before.URL != after.URL:
		d.Reason = "resource_mismatch"
	case before.AuthContext == "" || before.AuthContext == "anonymous" || before.AuthContext != after.AuthContext:
		d.Reason = "context_mismatch"
	case before.Status != http.StatusOK || !strings.Contains(before.Body, s.Value):
		d.Reason = "precondition_not_met"
	case d.ElapsedSeconds < float64(s.Seconds):
		d.Reason = "insufficient_elapsed_time"
	case s.Mode == "absolute" && s.TestedProof == "":
		d.Reason = "missing_intermediate_activity"
	default:
		if s.Mode == "absolute" {
			activity, ok := values[s.TestedProof].(contract.Response)
			if ok {
				d.IntermediateStatus = activity.Status
				if !activity.ObservedAt.IsZero() && !before.ObservedAt.IsZero() {
					d.IntermediateElapsedSeconds = activity.ObservedAt.Sub(before.ObservedAt).Seconds()
				}
			}
			if !ok || activity.URL != before.URL || activity.AuthContext != before.AuthContext || activity.Status != http.StatusOK || !strings.Contains(activity.Body, s.Value) || activity.ObservedAt.Before(before.ObservedAt) || activity.ObservedAt.After(after.ObservedAt) {
				d.Reason = "invalid_intermediate_activity"
				return d, nil
			}
			// If the activity was too early, this could equally be idle expiry.
			if after.ObservedAt.Sub(activity.ObservedAt).Seconds() >= float64(s.Seconds) {
				d.Reason = "idle_expiry_not_excluded"
				return d, nil
			}
		}
		if (after.Status == http.StatusUnauthorized || after.Status == http.StatusForbidden) && !strings.Contains(after.Body, s.Value) {
			d.Outcome = "secure"
			d.Reason = "server_denied_after_policy_interval"
		} else if after.Status == http.StatusOK && strings.Contains(after.Body, s.Value) {
			d.Outcome = "violation_candidate"
			d.Reason = "protected_content_remains_accessible"
		} else {
			d.Reason = "ambiguous_after_response"
		}
	}
	return d, nil
}
