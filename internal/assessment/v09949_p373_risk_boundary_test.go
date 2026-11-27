package assessment

import (
	"strings"
	"testing"
)

func TestV09949P373RiskWordingDoesNotPromoteUnverifiedEffects(t *testing.T) {
	report := UnifiedReport{
		Confirmed: []EvidenceEntry{
			{Category: "Verified presence, effect unknown", Severity: "critical", Exploitability: "not_demonstrated"},
			{Category: "Bounded verified effect", Severity: "medium", Exploitability: "bounded_boolean_query_influence_demonstrated"},
		},
		Potential:    []EvidenceEntry{{Category: "Version only", Severity: "critical", Exploitability: "potential"}},
		Observations: []EvidenceEntry{{Category: "Disclosure", Severity: "critical"}},
	}
	rows := report.Matrix()
	if len(rows) != 4 {
		t.Fatalf("unexpected rows: %d", len(rows))
	}
	if rows[0].RiskLevel != "critical" || rows[0].ExploitabilityStatus != "not_established" || !strings.Contains(rows[0].RiskBasis, "exploitability is not established") {
		t.Fatalf("confirmed with unverified effect overclaimed: %+v", rows[0])
	}
	if rows[1].RiskLevel != "medium" || rows[1].ExploitabilityStatus != "source_described_effect" || !strings.Contains(rows[1].RiskBasis, "demonstrated scope") {
		t.Fatalf("verified effect lost: %+v", rows[1])
	}
	if rows[2].RiskLevel != "provisional_critical" || rows[2].ExploitabilityStatus != "not_established" {
		t.Fatalf("potential promoted: %+v", rows[2])
	}
	if rows[3].RiskLevel != "not_rated" {
		t.Fatalf("observation promoted: %+v", rows[3])
	}
}
