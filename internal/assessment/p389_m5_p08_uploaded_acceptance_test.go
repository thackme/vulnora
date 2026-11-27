package assessment

import (
	"strings"
	"testing"
)

func TestP389UploadedConfirmedBoundedEffectsRetainEvidenceBoundaries(t *testing.T) {
	for _, name := range []string{"Exposed PHP configuration page", "PHP diagnostic internal path disclosure", "Controlled PHP upload execution verified", "Controlled cross-account authorization violation in owned PHP fixture"} {
		r := UnifiedReport{Confirmed: []EvidenceEntry{{Category: name, Classification: "confirmed", Severity: "medium", VerifiedEffect: "Approved bounded fixture effect", ExploitabilityStatus: "bounded_effect_verified", Exploitability: "not_established"}}}
		matrix := r.Matrix()
		if len(matrix) != 1 || matrix[0].ExploitabilityAssessment != "Bounded effect verified" || matrix[0].VerifiedEffect == "" || matrix[0].ExploitabilityStatus != "not_established" {
			t.Fatalf("%s: bounded and broad labels inconsistent: %+v", name, matrix)
		}
		flags := strings.Join(r.RiskReviewQueue()[0].RequiredReviews, ",")
		if strings.Contains(flags, "effect_evidence") || !strings.Contains(flags, "broader_exploitability_not_demonstrated") {
			t.Fatalf("%s: erroneous review flags %s", name, flags)
		}
	}
}

func TestP389PotentialMustNotPromoteReportedEffect(t *testing.T) {
	r := UnifiedReport{Potential: []EvidenceEntry{{Category: "PHP technology disclosure", Classification: "potential", Severity: "info", VerifiedEffect: "unsupported", ExploitabilityStatus: "bounded_effect_verified"}}}
	m := r.Matrix()[0]
	if m.VerifiedEffect != "" || m.ExploitabilityStatus != "not_established" || m.ExploitabilityAssessment != "Not established" {
		t.Fatalf("potential proof promoted: %+v", m)
	}
}
