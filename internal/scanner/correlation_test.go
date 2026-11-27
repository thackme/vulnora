package scanner

import (
	"github.com/YOUR_USERNAME/php-assessment/internal/assessment"
	"github.com/YOUR_USERNAME/php-assessment/internal/workflow"
	"strings"
	"testing"
)

func TestV037CapabilityLinksRequireSameResourceAndIndependentProof(t *testing.T) {
	defs := []workflow.Definition{{ID: "consumer", Requires: "controlled_file_read"}}
	caps := []assessment.Capability{{Name: "controlled_file_read", SourceWorkflow: "producer", SourceURL: "http://127.0.0.1:8080/fi/?token=private", EvidenceOperations: []string{"verify.canary"}}}
	links := CorrelateCapabilities(defs, nil, nil)
	if len(links) != 1 || links[0].Outcome != "blocked" {
		t.Fatalf("missing capability must block: %+v", links)
	}
	links = CorrelateCapabilities(defs, caps, nil)
	if links[0].Outcome != "not_verified" {
		t.Fatalf("missing consumer proof: %+v", links)
	}
	proof := Finding{RuleID: "consumer", Status: "confirmed", URL: "http://127.0.0.1:8080/other/", EvidenceRecords: []workflow.EvidenceRecord{{Operation: "verify.canary", Observation: "condition satisfied"}}}
	links = CorrelateCapabilities(defs, caps, []Finding{proof})
	if links[0].Outcome != "resource_mismatch" {
		t.Fatalf("cross resource must not correlate: %+v", links)
	}
	proof.URL = "http://127.0.0.1:8080/fi/?page=default"
	proof.EvidenceRecords = nil
	links = CorrelateCapabilities(defs, caps, []Finding{proof})
	if links[0].Outcome != "not_verified" {
		t.Fatalf("proof absent: %+v", links)
	}
	proof.EvidenceRecords = []workflow.EvidenceRecord{{Operation: "verify.canary", Observation: "condition satisfied"}}
	links = CorrelateCapabilities(defs, caps, []Finding{proof})
	if links[0].Outcome != "verified_dependency" || strings.Contains(links[0].ProducerURL, "private") {
		t.Fatalf("dependency/redaction wrong: %+v", links)
	}
}

func TestV037RedactOnlyExportNotOriginal(t *testing.T) {
	url := "http://lab.test/x?input=VULNORA_CMD_BASE&item=1"
	r := Report{RuleChecked: []string{url}, Findings: []Finding{{URL: url}}, VerifiedCapabilities: []assessment.Capability{{SourceURL: url}}, AssessmentResults: []AssessmentResult{{ResourceURL: url}}}
	redactReportURLs(&r)
	if !strings.Contains(r.RuleChecked[0], "%5BREDACTED%5D") || strings.Contains(r.RuleChecked[0], "VULNORA_CMD_BASE") || !strings.Contains(r.RuleChecked[0], "item=1") || strings.Contains(r.Findings[0].URL, "VULNORA_CMD_BASE") || strings.Contains(r.VerifiedCapabilities[0].SourceURL, "VULNORA_CMD_BASE") || strings.Contains(r.AssessmentResults[0].ResourceURL, "VULNORA_CMD_BASE") {
		t.Fatalf("redaction: %+v", r)
	}
	if !strings.Contains(url, "VULNORA_CMD_BASE") {
		t.Fatal("original mutated")
	}
}
