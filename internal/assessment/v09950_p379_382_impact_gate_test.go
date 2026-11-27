package assessment

import (
	"strings"
	"testing"
)

func TestV09950P379VerifiedPHPErrorScoringGate(t *testing.T) {
	name := "PHP diagnostic internal path disclosure"
	proof := "PHP diagnostic exposed an absolute internal PHP file path and line number (values redacted)"
	rating := AutomaticFindingCVSS(name, "confirmed", proof, "http://lab/error.php")
	if rating == nil || rating.Score <= 0 || rating.RatingType != "conditional_scenario_not_verified_impact" || !strings.Contains(rating.Assumptions, "C:L") {
		t.Fatalf("incorrect bounded disclosure rating: %+v", rating)
	}
	if AutomaticFindingCVSS(name, "potential", proof, "http://lab/error.php") != nil || AutomaticFindingCVSS(name, "confirmed", "Generic error", "http://lab/error.php") != nil {
		t.Fatal("unverified disclosure scored")
	}
	if AutomaticFindingCVSS("PHP technology disclosure via workflow", "potential", "X-Powered-By: PHP/8.2", "http://lab/") != nil {
		t.Fatal("header improperly scored")
	}
}

func TestV09950P381VerifiedNarrativeNoContradiction(t *testing.T) {
	r := UnifiedReport{Confirmed: []EvidenceEntry{{Category: "Exposed PHP configuration page", Classification: "confirmed", ExploitabilityStatus: "bounded_effect_verified", VerifiedEffect: "PHP configuration returned HTTP 200", Evidence: "HTTP 200 included phpinfo markers", Severity: "medium"}}}
	m := r.Matrix()[0]
	if !strings.Contains(m.ConfidenceBasis, "Verified bounded effect") || strings.Contains(m.ConfidenceBasis, "no explicit effect") || !strings.Contains(m.RiskBasis, "bounded") || !strings.Contains(m.ImpactScope, "Verified bounded") {
		t.Fatalf("contradictory narrative: %+v", m)
	}
}
