package assessment

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestV09950PriorityScoreEvidenceBoundaries(t *testing.T) {
	cases := []struct {
		group, severity, proof string
		expected               float64
		provisional            bool
	}{
		{"confirmed", "critical", "", 9.0, false},
		{"confirmed", "medium", "bounded control", 6.0, false},
		{"confirmed", "low", "", 3.0, false},
		{"potential", "critical", "", 5.9, true},
		{"potential", "informational", "", 0.7, true},
	}
	for _, tc := range cases {
		p := calculatePriorityScore(tc.group, tc.severity, tc.proof)
		if p == nil || p.Value != tc.expected || p.Provisional != tc.provisional || p.Model != PriorityScoringModel {
			t.Errorf("unexpected priority %#v for %#v", p, tc)
		}
	}
	for _, group := range []string{"observation", "negative_control", "manual"} {
		if calculatePriorityScore(group, "critical", "bounded proof") != nil {
			t.Fatalf("%s should never receive a vulnerability priority score", group)
		}
	}
	if calculatePriorityScore("confirmed", "not_rated", "") != nil {
		t.Fatal("missing severity cannot be scored")
	}
	if calculatePriorityScore("potential", "not_rated", "") != nil {
		t.Fatal("missing potential severity cannot be scored")
	}
}

func TestV09950PriorityAutomaticallyPropagatesToAllReportFormats(t *testing.T) {
	r := UnifiedReport{Confirmed: []EvidenceEntry{{Category: "Exposed phpinfo", Classification: "confirmed", Severity: "medium", Evidence: "HTTP 200"}, {Category: "Bounded command", Classification: "confirmed", Severity: "medium", Exploitability: "bounded marker"}}, Potential: []EvidenceEntry{{Category: "CVE example", Classification: "potential", Severity: "critical"}, {Category: "Reflection needs review", Classification: "potential", Severity: "informational"}}, Observations: []EvidenceEntry{{Category: "PHP version", Classification: "observed", Severity: "critical"}}}
	m := r.Matrix()
	if len(m) != 5 || m[0].PriorityScore.Value != 5.5 || m[1].PriorityScore.Value != 6.0 || m[2].PriorityScore.Value != 5.9 || m[3].PriorityScore.Value != 0.7 || m[4].PriorityScore != nil {
		t.Fatalf("unexpected priority rows: %+v", m)
	}
	out := filepath.Join(t.TempDir(), "report.html")
	if err := WriteHTML(out, r); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "<th>Priority</th>") {
		t.Fatal("legacy heuristic priority must not be displayed as CVSS")
	}
	md := r.Markdown()
	if strings.Contains(md, "Priority (0–10)") || strings.Contains(md, "Automatic priority (not CVSS)") {
		t.Fatal("legacy heuristic priority still visible")
	}
	report := r
	report.AssessmentMatrix = report.Matrix()
	payload, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(payload), `"priority_score"`) || !strings.Contains(string(payload), `"model":"vulnora-priority-v1"`) {
		t.Fatal("missing structured priority score in report JSON")
	}
}
