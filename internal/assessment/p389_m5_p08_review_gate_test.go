package assessment

import (
	"strings"
	"testing"
)

func TestP389M5P08BoundedEffectRequiresBroaderReviewNotRepeatProof(t *testing.T) {
	r := UnifiedReport{Confirmed: []EvidenceEntry{{Category: "Exposed PHP configuration page", Classification: "confirmed", Severity: "medium", Exploitability: "not_established", ExploitabilityStatus: "bounded_effect_verified", VerifiedEffect: "PHP configuration marker fetched", ImpactScope: "Not established beyond source evidence", CVSS: &CVSSRating{Version: "3.1", Vector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N", Score: 4.3, Source: "scanner:conditional-evidence-profile", RatingType: "conditional_scenario_not_verified_impact"}}}}
	rows := r.RiskReviewQueue()
	if len(rows) != 1 {
		t.Fatalf("expected one row, got %+v", rows)
	}
	flags := strings.Join(rows[0].RequiredReviews, ",")
	if strings.Contains(flags, "effect_evidence") {
		t.Fatalf("verified bounded effect wrongly requested again: %s", flags)
	}
	for _, required := range []string{"broader_exploitability_not_demonstrated", "cvss_scenario_assumptions_and_impact", "deployment_and_business_impact"} {
		if !strings.Contains(flags, required) {
			t.Fatalf("missing %s in %s", required, flags)
		}
	}
	if m := r.Matrix()[0]; m.ExploitabilityStatus != "not_established" || m.VerifiedEffect == "" {
		t.Fatalf("incorrect promotion or loss of bounded effect: %+v", m)
	}
}

func TestP389P08NonDemonstrationLabelsFailClosed(t *testing.T) {
	labels := []string{"failed", "pending", "review_required", "requires-review", "unconfirmed", "not_confirmed", "pending_native_proof", "failed_negative_control", "review_requested"}
	for _, label := range labels {
		if sourceDescribesDemonstratedEffect(label) {
			t.Errorf("unsupported exploitability label promoted: %q", label)
		}
	}
	if !sourceDescribesDemonstratedEffect("bounded_boolean_query_influence_demonstrated") {
		t.Fatal("existing positive proof label rejected")
	}
}
