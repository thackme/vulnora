package assessment

import "testing"

func TestV09910EvidenceRisk(t *testing.T) {
	for _, tc := range []struct {group, severity, want string}{
		{"confirmed", "medium", "medium"}, {"potential", "critical", "provisional_critical"},
		{"potential", "info", "provisional_informational"}, {"confirmed", "", "not_rated"},
		{"observation", "critical", "not_rated"}, {"negative_control", "high", "not_rated"},
		{"manual", "high", "not_rated"},
	} { got, reason := evidenceRisk(tc.group, tc.severity); if got != tc.want || reason == "" { t.Errorf("%s/%s: got %s (%s)",tc.group,tc.severity,got,reason) } }
}

func TestV09910RiskMatrixPreservesImpact(t *testing.T) {
	r := UnifiedReport{Confirmed: []EvidenceEntry{{Category:"Controlled test", Severity:"medium", ImpactScope:"Lab marker only"}}, Potential: []EvidenceEntry{{Category:"Heuristic", Severity:"high"}}}
	m := r.Matrix()
	if m[0].RiskLevel != "medium" || m[0].ImpactScope != "Lab marker only" || m[1].RiskLevel != "provisional_high" || m[1].Exploitability != "not_established" { t.Fatalf("incorrect matrix: %+v",m) }
	if r.SubmissionSummary().Remediation[1].RiskLevel != "provisional_high" { t.Fatal("risk not propagated to priorities") }
}
