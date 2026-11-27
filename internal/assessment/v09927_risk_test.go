package assessment

import "testing"

func TestV09927SourceEffectBoundary(t *testing.T) {
	e := EvidenceEntry{Severity:"high", Exploitability:"source effect"}
	r := UnifiedReport{Confirmed:[]EvidenceEntry{e, {Severity:"high"}}, Potential:[]EvidenceEntry{e}, Observations:[]EvidenceEntry{e}, NegativeControls:[]EvidenceEntry{e}, ManualEvidence:[]EvidenceEntry{e}}
	m := r.Matrix()
	if len(m) != 6 || m[0].ExploitabilityStatus != "source_described_effect" || m[0].Exploitability != e.Exploitability { t.Fatalf("unexpected matrix: %+v", m) }
	for i, row := range m[1:] {
		if row.Exploitability != "not_established" || row.ExploitabilityStatus != "not_established" || row.ConfidenceBasis == "" { t.Fatalf("row %d promoted: %+v", i+1,row) }
	}
	if m[2].SourceExploitability != e.Exploitability || m[2].RiskLevel != "provisional_high" || m[3].RiskLevel != "not_rated" { t.Fatal("source provenance or risk policy lost") }
}
