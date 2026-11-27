package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func fixture(t *testing.T, v any) string {
	t.Helper()
	b, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	p := filepath.Join(t.TempDir(), "evidence.json")
	if e = os.WriteFile(p, b, 0600); e != nil {
		t.Fatal(e)
	}
	return p
}
func TestIngestControlsWithoutPromotingExploitability(t *testing.T) {
	r := report{Sources: map[string]string{}}
	s := scan{Target: "http://127.0.0.1:8080", Status: "completed", AuthStatus: "authenticated_verified_with_cookie", Assessments: []assessment{{Workflow: "r3-generic-upload-policy-bounded", Outcome: "policy_controls_observed"}, {Workflow: "r4-php-serialized-post-bounded", Outcome: "observed"}, {Workflow: "r8-session-access-evidence", Outcome: "applicability_observed"}, {Workflow: "automatic-reflection-triage", Outcome: "observed"}}}
	if e := ingest(&r, fixture(t, s), map[string]bool{}); e != nil {
		t.Fatal(e)
	}
	if len(r.Evidence) != 3 {
		t.Fatalf("unexpected evidence %v", r.Evidence)
	}
	for _, v := range r.Evidence {
		if v.Outcome == "confirmed" {
			t.Fatal("control promoted to finding")
		}
	}
}
func TestNoUnverifiedSessionEvidence(t *testing.T) {
	r := report{Sources: map[string]string{}}
	s := scan{Target: "http://127.0.0.1:8080", Status: "completed", AuthStatus: "login-page-observed-with-cookie", Assessments: []assessment{{Workflow: "r8-session-access-evidence", Outcome: "applicability_observed"}}}
	if e := ingest(&r, fixture(t, s), map[string]bool{}); e != nil {
		t.Fatal(e)
	}
	if len(r.Evidence) != 0 {
		t.Fatal("unverified session accepted")
	}
}
func TestRejectIncompleteScan(t *testing.T) {
	r := report{Sources: map[string]string{}}
	s := scan{Target: "http://127.0.0.1:8080", Status: "partial", Assessments: []assessment{{Workflow: "r3-generic-upload-policy-bounded", Outcome: "policy_controls_observed"}}}
	if e := ingest(&r, fixture(t, s), map[string]bool{}); e == nil {
		t.Fatal("accepted incomplete scan")
	}
}
func TestScopeNeverAutoAccepted(t *testing.T) {
	s := scope{}
	for i := 0; i < 31; i++ {
		s.Entries = append(s.Entries, struct {
			ID     string `json:"id"`
			Status string `json:"status"`
		}{ID: "T", Status: "pending"})
	}
	r, e := run(fixture(t, s), nil, "", "")
	if e != nil {
		t.Fatal(e)
	}
	if r.Decision != "review_required" || r.PendingScope != 31 {
		t.Fatalf("incorrect signoff %v", r)
	}
}
func TestSummaryDiscrepancyPreserved(t *testing.T) {
	r := report{Sources: map[string]string{}}
	summary := fixture(t, []summaryItem{{Deployment: "php-cgi", Base: "http://127.0.0.1:18292/p290/", Status: "blocked"}})
	s := scan{Target: "http://127.0.0.1:18292/p290/", Status: "completed", AuthStatus: "authenticated_verified_with_cookie"}
	if e := reconcileSummary(&r, summary, fixture(t, s)); e != nil {
		t.Fatal(e)
	}
	if len(r.DeploymentDiscrepancies) != 1 {
		t.Fatal("discrepancy lost")
	}
}

func TestP368InertRetrievalEvidenceDoesNotBecomeExploitability(t *testing.T) {
	for _, result := range []string{"retrieval_observed", "retrieval_not_observed"} {
		r := report{Sources: map[string]string{}}
		s := scan{Target: "http://127.0.0.1:8080/r3lab/", Status: "completed", Assessments: []assessment{{Workflow: "r3-generic-upload-policy-bounded", Outcome: result}}}
		if err := ingest(&r, fixture(t, s), map[string]bool{}); err != nil {
			t.Fatal(err)
		}
		if len(r.Evidence) != 1 || r.Evidence[0].Outcome != result || r.Evidence[0].Category == "" {
			t.Fatalf("unexpected retrieval evidence: %+v", r.Evidence)
		}
		if r.Evidence[0].Notes == "" {
			t.Fatal("missing safety qualification")
		}
	}
}
