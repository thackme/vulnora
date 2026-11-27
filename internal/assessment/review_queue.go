package assessment

import (
	"sort"
	"strings"
)

// AdvisoryReviewRow preserves source applicability without asserting exposure.
type AdvisoryReviewRow struct {
	Source         string   `json:"source"`
	Sources        []string `json:"source_files"`
	Target         string   `json:"target"`
	ID             string   `json:"id"`
	VersionStatus  string   `json:"version_status"`
	ExposureStatus string   `json:"exposure_status"`
	Severity       string   `json:"source_severity"`
	Confidence     string   `json:"source_confidence"`
	Decision       string   `json:"review_decision"`
	Reason         string   `json:"reason"`
	Remediation    string   `json:"remediation"`
	Conditions     []string `json:"conditions_unverified"`
	References     []string `json:"references"`
}

func advisoryReview(source, target, id, version, exposure, severity, confidence, reason, remediation string, conditions, references []string) AdvisoryReviewRow {
	decision := "applicability_review_required"
	switch {
	case version == "upstream_affected_range" && exposure == "potential":
		decision = "runtime_prerequisite_review_required"
	case version == "upstream_fixed_range" && exposure == "not_demonstrated":
		decision = "upstream_range_only_vendor_review_required"
	}
	return AdvisoryReviewRow{Source: source, Sources: []string{source}, Target: target, ID: id, VersionStatus: version, ExposureStatus: exposure, Severity: severity, Confidence: confidence, Decision: decision, Reason: reason, Remediation: remediation, Conditions: append([]string{}, conditions...), References: append([]string{}, references...)}
}

// RiskReviewRow identifies missing evidence rather than substituting scores.
type RiskReviewRow struct {
	Reference       string   `json:"reference"`
	Category        string   `json:"category"`
	Endpoint        string   `json:"endpoint"`
	Sources         string   `json:"sources"`
	RiskLevel       string   `json:"risk_level"`
	RequiredReviews []string `json:"required_reviews"`
}

func (r UnifiedReport) RiskReviewQueue() []RiskReviewRow {
	out := []RiskReviewRow{}
	for _, m := range r.Matrix() {
		if m.Group != "confirmed" && m.Group != "potential" {
			continue
		}
		gaps := []string{"deployment_and_business_impact"}
		if m.Group == "potential" {
			gaps = append(gaps, "validate_finding")
		}
		if m.RiskLevel == "not_rated" {
			gaps = append(gaps, "source_severity")
		}
		if m.ExploitabilityStatus != "source_described_effect" && strings.TrimSpace(m.VerifiedEffect) == "" {
			gaps = append(gaps, "effect_evidence")
		}
		if m.ExploitabilityStatus != "source_described_effect" && strings.TrimSpace(m.VerifiedEffect) != "" {
			gaps = append(gaps, "broader_exploitability_not_demonstrated")
		}
		if m.CVSS != nil && m.CVSS.RatingType == "conditional_scenario_not_verified_impact" {
			gaps = append(gaps, "cvss_scenario_assumptions_and_impact")
		}
		if strings.TrimSpace(m.ImpactScope) == "Not established beyond source evidence" || strings.TrimSpace(m.ImpactScope) == "" {
			gaps = append(gaps, "impact_scope")
		}
		if strings.TrimSpace(m.Remediation) == "" {
			gaps = append(gaps, "remediation")
		}
		out = append(out, RiskReviewRow{Reference: m.Reference, Category: m.Category, Endpoint: m.Endpoint, Sources: m.Sources, RiskLevel: m.RiskLevel, RequiredReviews: gaps})
	}
	return out
}

// consolidateAdvisoryReview joins identical advisory decisions for the same
// target while preserving every source. Conflicting decisions are never hidden.
func consolidateAdvisoryReview(rows []AdvisoryReviewRow) []AdvisoryReviewRow {
	out := make([]AdvisoryReviewRow, 0, len(rows))
	seen := map[string]int{}
	for _, r := range rows {
		key := strings.Join([]string{r.Target, r.ID, r.VersionStatus, r.ExposureStatus, r.Decision, r.Severity, r.Confidence, r.Reason, r.Remediation, strings.Join(r.Conditions, "\x1f")}, "\x00")
		if at, ok := seen[key]; ok {
			old := &out[at]
			if !containsReviewString(old.Sources, r.Source) {
				old.Sources = append(old.Sources, r.Source)
			}
			for _, v := range r.References {
				if !containsReviewString(old.References, v) {
					old.References = append(old.References, v)
				}
			}
		} else {
			r.Sources = []string{r.Source}
			seen[key] = len(out)
			out = append(out, r)
		}
	}
	for i := range out {
		sort.Strings(out[i].Sources)
		sort.Strings(out[i].References)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Target != out[j].Target {
			return out[i].Target < out[j].Target
		}
		if out[i].ID != out[j].ID {
			return out[i].ID < out[j].ID
		}
		return out[i].Decision < out[j].Decision
	})
	return out
}
func containsReviewString(xs []string, v string) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}
