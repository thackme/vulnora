package assessment

import "fmt"

// Review metadata only; the actual protected marker and identity are not exported.
func sessionTimeoutReview(mode, outcome, reason string, policy int, elapsed float64, before, after, intermediate int, activity float64) (string, bool) {
	if (mode != "idle" && mode != "absolute") || policy < 1 || elapsed < float64(policy) || before != 200 {
		return "session timeout control metadata incomplete or inconsistent", false
	}
	if mode == "absolute" && (intermediate != 200 || activity < 0 || activity > elapsed || elapsed-activity >= float64(policy)) {
		return "absolute timeout intermediate activity not established", false
	}
	valid := (outcome == "secure" && reason == "server_denied_after_policy_interval" && (after == 401 || after == 403)) || (outcome == "violation_candidate" && reason == "protected_content_remains_accessible" && after == 200)
	if !valid { return "session timeout outcome inconclusive or unsupported by source metadata", false }
	return fmt.Sprintf("source session timeout: %s; outcome=%s; policy=%ds; elapsed=%.3fs; HTTP %d to %d; scoped source control only", mode, outcome, policy, elapsed, before, after), true
}
