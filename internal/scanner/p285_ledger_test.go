package scanner

import (
	"encoding/json"
	"github.com/YOUR_USERNAME/php-assessment/internal/workflow"
	"strings"
	"testing"
)

func TestP285WorkflowSeparatesVulnerabilityAndObservationCounts(t *testing.T) {
	defs := []workflow.Definition{{ID: "bounded-check"}, {ID: "independent"}}
	report := Report{
		Findings:         []Finding{{RuleID: "bounded-check", Status: "confirmed"}, {RuleID: "bounded-check", Status: "potential"}, {RuleID: "bounded-check", Status: "inconclusive"}, {RuleID: "independent", Status: "confirmed"}},
		Observations:     []Finding{{RuleID: "bounded-check", Status: "observed"}, {RuleID: "bounded-check", Status: "observed"}},
		ChainAssessments: []Finding{{RuleID: "bounded-check"}},
	}
	rows := reconcileWorkflowOutcomes(defs, report)
	if len(rows) != 2 {
		t.Fatalf("unexpected ledger: %+v", rows)
	}
	got := rows[0]
	if got.Findings != 3 || got.ConfirmedFindings != 1 || got.PotentialFindings != 1 || got.OtherFindings != 1 || got.Observations != 2 || got.ChainAssessments != 1 || got.Outcome != "result_observed" {
		t.Fatalf("wrong attribution: %+v", got)
	}
	if rows[1].Findings != 1 || rows[1].Observations != 0 {
		t.Fatalf("independent evidence attribution changed: %+v", rows[1])
	}
	raw, err := json.Marshal(got)
	if err != nil || !strings.Contains(string(raw), `"confirmed_findings":1`) || !strings.Contains(string(raw), `"observations":2`) {
		t.Fatalf("metadata serialization: %v %s", err, raw)
	}
}

func TestP285ObservationOnlyNeverCountedAsConfirmedFinding(t *testing.T) {
	rows := reconcileWorkflowOutcomes([]workflow.Definition{{ID: "r6"}}, Report{Observations: []Finding{{RuleID: "r6", Status: "observed"}}})
	if len(rows) != 1 || rows[0].Findings != 0 || rows[0].ConfirmedFindings != 0 || rows[0].Observations != 1 || rows[0].Outcome != "result_observed" {
		t.Fatalf("observation incorrectly upgraded: %+v", rows)
	}
}
