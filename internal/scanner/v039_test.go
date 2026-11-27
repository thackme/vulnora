package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/YOUR_USERNAME/php-assessment/internal/workflow"
)

func TestV039ExactWorkflowSelection(t *testing.T) {
	defs := []workflow.Definition{{ID: "a"}, {ID: "b"}, {ID: "c"}}
	got, err := SelectWorkflowIDs(defs, []string{"c", "a"})
	if err != nil || len(got) != 2 || got[0].ID != "a" || got[1].ID != "c" {
		t.Fatalf("selection: %+v: %v", got, err)
	}
	for _, ids := range [][]string{{"absent"}, {"a", "a"}, {"a", " "}} {
		if _, err := SelectWorkflowIDs(defs, ids); err == nil {
			t.Fatalf("accepted invalid selection %+v", ids)
		}
	}
}

func TestV039ChainNormalizationNotVulnerability(t *testing.T) {
	r := Report{Findings: []Finding{{RuleID: "disclosure", Status: "potential"}}, ChainAssessments: []Finding{{RuleID: "chain-pass", Kind: "chain", Status: "verified", URL: "http://example.test/chain/", EvidenceRecords: []workflow.EvidenceRecord{{Operation: "verify.chain_dependency"}}}, {RuleID: "chain-fail", Kind: "chain", Status: "blocked", Evidence: "sql_injection_not_verified"}}}
	a := normalizeAssessmentResults(r)
	if len(a) != 3 || a[1].SourceKind != "chain" || a[1].Outcome != "verified" || a[1].VerificationScope != "controlled_data_dependency" || len(a[1].EvidenceOperations) != 1 || a[2].SourceKind != "chain" || a[2].Outcome != "blocked" || a[2].Reason != "sql_injection_not_verified" {
		t.Fatalf("bad normalization: %+v", a)
	}
}

func TestV039SelectionDoesNotExecuteOtherWorkflows(t *testing.T) {
	var count int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { count++; w.Write([]byte("hello")) }))
	defer server.Close()
	root := filepath.Join("..", "..")
	_, err := Run(context.Background(), Config{Target: server.URL + "/", RulesDir: t.TempDir(), WorkflowsDir: filepath.Join(root, "examples", "php-cross-chain"), RequireWorkflows: true, WorkflowIDs: []string{"missing-id"}, MaxPages: 1})
	if err == nil || !strings.Contains(err.Error(), "selected workflow IDs not found") || count != 0 {
		t.Fatalf("selection did not fail closed, err=%v requests=%d", err, count)
	}
}

func TestV039RedactsNestedEvidenceURLs(t *testing.T) {
	raw := "http://localhost/test?token=secret123&item=1"
	r := Report{ChainAssessments: []Finding{{URL: raw, EvidenceRecords: []workflow.EvidenceRecord{{ResourceURL: raw}}}}, Findings: []Finding{{EvidenceRecords: []workflow.EvidenceRecord{{ResourceURL: raw}}}}}
	redactReportURLs(&r)
	if strings.Contains(r.ChainAssessments[0].URL, "secret123") || strings.Contains(r.ChainAssessments[0].EvidenceRecords[0].ResourceURL, "secret123") || strings.Contains(r.Findings[0].EvidenceRecords[0].ResourceURL, "secret123") {
		t.Fatalf("nested URL leak: %+v", r)
	}
}
