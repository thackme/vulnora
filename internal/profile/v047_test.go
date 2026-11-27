package profile

import (
	"strings"
	"testing"
)

func TestV047ReadinessDoesNotClaimRuntimeVerification(t *testing.T) {
	p := Loaded{Manifest: Manifest{Checks: []Check{
		{WorkflowID: "mapped-approved-fi-canary", Mode: "active", Discovery: &Discovery{PathSuffix: "/fi/", Parameter: "page"}},
		{WorkflowID: "mapped-approved-sql-boolean", Mode: "active", Discovery: &Discovery{PathSuffix: "/sql.php", Parameter: "item"}},
	}}}
	pending := p.Readiness(false, "", "")
	if len(pending) != 2 || pending[0].Outcome != "needs_approval" || pending[1].Outcome != "needs_approval" {
		t.Fatalf("approval not enforced: %+v", pending)
	}
	pending = p.Readiness(true, "", "")
	if pending[0].Outcome != "needs_canary" || pending[1].Outcome != "configured_unverified" || !strings.Contains(pending[1].Reason, "database driver") {
		t.Fatalf("bad prerequisite classification %+v", pending)
	}
	ready := p.Readiness(true, "canary.txt", "PRIVATE_MARKER")
	if ready[0].Outcome != "configured_unverified" || strings.Contains(ready[0].Reason, "PRIVATE_MARKER") {
		t.Fatalf("not redacted or bad status %+v", ready)
	}
}
