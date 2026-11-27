package assessment

import (
	"strings"
	"testing"
)

func TestV09948UnifiedWorkflowLedger(t *testing.T) {
	dir := t.TempDir()

	a := testReport(t, dir, "source-a.json", `{
        "target":"http://127.0.0.1:8080/",
        "status":"completed",
        "workflow_outcomes":[
            {
                "id":"r4-check",
                "outcome":"result_observed",
                "reason":"controlled marker observed",
                "findings":1,
                "parameter_assessments":1
            },
            {
                "id":"r8-check",
                "outcome":"not_assessed",
                "reason":"authentication prerequisite missing",
                "findings":0
            }
        ]
    }`)

	b := testReport(t, dir, "source-b.json", `{
        "target":"http://127.0.0.1:8091/",
        "status":"completed",
        "workflow_outcomes":[
            {
                "id":"r4-check",
                "outcome":"assessed_no_finding",
                "reason":"",
                "parameter_assessments":1
            }
        ]
    }`)

	report, err := BuildUnifiedReport([]string{a, b}, "")
	if err != nil {
		t.Fatal(err)
	}

	if len(report.WorkflowOutcomes) != 3 {
		t.Fatalf(
			"expected 3 workflow rows; got %d",
			len(report.WorkflowOutcomes),
		)
	}

	first := report.WorkflowOutcomes[0]
	if first.ID != "r4-check" ||
		first.Outcome != "result_observed" ||
		first.Findings != 1 ||
		first.ParameterAssessments != 1 ||
		first.SourceFile != "source-a.json" {
		t.Fatalf("first workflow corrupted: %+v", first)
	}

	skipped := report.WorkflowOutcomes[1]
	if skipped.Outcome != "not_assessed" ||
		skipped.Reason != "authentication prerequisite missing" {
		t.Fatalf("skipped reason lost: %+v", skipped)
	}

	second := report.WorkflowOutcomes[2]
	if second.SourceFile != "source-b.json" ||
		second.ID != "r4-check" ||
		second.Reason != "Reason missing in source report; requires review" {
		t.Fatalf("source provenance or missing reason lost: %+v", second)
	}

	if len(report.Confirmed) != 0 ||
		len(report.NegativeControls) != 0 {
		t.Fatal("workflow ledger incorrectly promoted into findings")
	}

	markdown := report.Markdown()

	for _, required := range []string{
		"## Workflow execution outcomes",
		"source-a.json",
		"source-b.json",
		"authentication prerequisite missing",
		"Reason missing in source report; requires review",
	} {
		if !strings.Contains(markdown, required) {
			t.Fatalf("Markdown missing %q", required)
		}
	}
}

func TestV09948UnifiedLedgerRejectsMissingIdentity(t *testing.T) {
	p := testReport(t, t.TempDir(), "invalid.json", `{
        "target":"http://127.0.0.1:8080/",
        "status":"completed",
        "workflow_outcomes":[{
            "id":"",
            "outcome":"not_assessed",
            "reason":"missing prerequisites"
        }]
    }`)

	if _, err := BuildUnifiedReport([]string{p}, ""); err == nil {
		t.Fatal("missing workflow ID incorrectly accepted")
	}
}

func TestV09948LegacyReportWithoutLedger(t *testing.T) {
	p := testReport(t, t.TempDir(), "legacy.json", `{
        "target":"http://127.0.0.1/",
        "status":"completed",
        "findings":[]
    }`)

	report, err := BuildUnifiedReport([]string{p}, "")
	if err != nil {
		t.Fatal(err)
	}

	if len(report.WorkflowOutcomes) != 0 {
		t.Fatal("invented workflow outcomes for legacy report")
	}
}
