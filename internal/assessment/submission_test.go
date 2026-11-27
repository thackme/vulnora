package assessment

import (
	"strings"
	"testing"
)

func TestV098SubmissionCoverageAndPriority(t *testing.T) {
	r := UnifiedReport{
		Sources: []SourceSummary{{File:"a.json", Target:"http://localhost/a", SecurityLevel:"low"}, {File:"b.json", Target:"http://localhost/b", SecurityLevel:"high"}},
		Confirmed: []EvidenceEntry{{Category:"Command injection", Classification:"confirmed", Severity:"medium", SourceFile:"a.json"}, {Category:"SQL injection", Classification:"confirmed", Severity:"high", SourceFile:"a.json"}},
		Potential: []EvidenceEntry{{Category:"PHP disclosure", Classification:"potential", SourceFile:"a.json", SourceFiles:[]string{"a.json","b.json"}, Severity:"high"}},
		NegativeControls: []EvidenceEntry{{Category:"Command injection", Classification:"not_observed", SourceFile:"b.json"}},
		ManualEvidence: []EvidenceEntry{{Category:"Reflected XSS", SourceFile:"a.json"}},
	}
	s := r.SubmissionSummary()
	if len(s.Coverage)!=5 || len(s.Remediation)!=3 || s.Remediation[0].Category!="SQL injection" || s.Remediation[2].Reference!="potential:3" {
		t.Fatalf("unexpected submission summary: %+v", s)
	}
	if !strings.Contains(r.Markdown(),"Executive summary") || !strings.Contains(r.Markdown(),"Vulnerability coverage by source") {
		t.Fatal("missing Markdown sections")
	}
}

func TestV098DedicatedCategory(t *testing.T) {
	if dedicatedCategory("http://localhost/dvwa/vulnerabilities/exec/")!="Command injection" || dedicatedCategory("http://localhost/other")!="DVWA assessment" {
		t.Fatal("incorrect category")
	}
}

func TestV098LegacyTraversalInconclusive(t *testing.T) {
	p := testReport(t, t.TempDir(), "old.json", `{"target":"http://localhost/","status":"completed","parameter_assessments":[{"workflow":"generic-path-traversal","url":"http://localhost/","parameter":"page","outcome":"not_observed"}]}`)
	r, err := BuildUnifiedReport([]string{p}, "")
	if err != nil || len(r.NegativeControls)!=0 || len(r.Observations)!=1 || r.Observations[0].Classification!="inconclusive" {
		t.Fatalf("legacy traversal incorrectly classified: %+v %v", r, err)
	}
}
