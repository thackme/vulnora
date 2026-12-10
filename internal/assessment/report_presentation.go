package assessment

import (
	"sort"
	"strings"
)

// reportPresentationRows partitions visible report entries without changing the
// source classifications or values in UnifiedReport/Matrix.
// Runtime and component applicability records are presented separately.
func reportPresentationRows(rows []MatrixRow) (findings, advisories, nonfindings []MatrixRow, applicationPotential int) {
	for _, row := range rows {
		switch {
		case isVersionRangeAdvisory(row) || isComponentInventoryAdvisory(row):
			advisories = append(advisories, row)
		case row.Group == "confirmed" || row.Group == "potential":
			findings = append(findings, row)
			if row.Group == "potential" {
				applicationPotential++
			}
		default:
			nonfindings = append(nonfindings, row)
		}
	}
	// Keep related advisory records adjacent without changing their source references.
	sort.SliceStable(advisories, func(i, j int) bool {
		return advisories[i].Category < advisories[j].Category
	})
	return
}

func isVersionRangeAdvisory(row MatrixRow) bool {
	category := strings.ToLower(strings.TrimSpace(row.Category))
	evidence := strings.ToLower(row.Evidence)
	return row.Group == "potential" &&
		row.VerifiedEffect == "" &&
		strings.HasPrefix(category, "php runtime advisory cve-") &&
		(strings.Contains(evidence, "upstream_affected_range") ||
			strings.Contains(evidence, "upstream_fixed_range"))
}

// conciseFindingImpact is a presentation-only explanation. It preserves any
// source-specific impact instead of replacing it with generic boilerplate.
// It never promotes observed behavior to a confirmed security impact.
func conciseFindingImpact(f MatrixRow) string {
	impact := strings.TrimSpace(f.ImpactScope)
	if impact != "" && impact != "Not established beyond source evidence" &&
		!strings.HasPrefix(impact, "Verified bounded behavior: ") {
		return impact
	}
	category := strings.ToLower(f.Category)
	evidence := strings.ToLower(f.Evidence)
	switch {
	case strings.Contains(category, "exposed php configuration"):
		return "Configuration disclosure is verified; the sensitivity of exposed settings and business impact depend on the deployment."
	case strings.Contains(category, "file inclusion"):
		return "The controlled test establishes a canary read, not access to other files or application secrets."
	case strings.Contains(category, "command interpretation"):
		return "The authorized test confirms a bounded command effect; actual production impact depends on unverified execution privileges."
	case strings.Contains(category, "deserialization"):
		return "The harmless PHP object hook was invoked; available gadget chains and practical application impact were not assessed."
	case strings.Contains(category, "reflected input"):
		if strings.Contains(evidence, "escaped") {
			return "The observed input was reflected with HTML escaping; browser script execution and user impact were not demonstrated."
		}
		return "Input reflection was observed; browser script execution and user impact were not demonstrated."
	case strings.Contains(category, "technology disclosure"):
		return "The response identifies PHP technology; no directly exploitable effect was demonstrated."
	case strings.Contains(category, "sql") && strings.Contains(evidence, "differential"):
		return "The response differential does not independently establish database query execution or compromise."
	}
	if f.VerifiedEffect != "" {
		return "The verified effect is bounded to the configured test; additional application impact is not established."
	}
	if basis := strings.TrimSpace(f.RiskBasis); basis != "" {
		return basis
	}
	return "Deployment-specific impact has not been established from the available evidence."
}

// Component metadata is advisory evidence, not a demonstrated application finding.
func isComponentInventoryAdvisory(row MatrixRow) bool {
	return (row.Group == "potential" || row.Group == "observation") && row.VerifiedEffect == "" && strings.EqualFold(strings.TrimSpace(row.Category), "Composer inventory advisory CVE-2017-9841") && (row.Parameter == "composer_lock" || row.Parameter == "composer_installed")
}

func advisoryPresentationCounts(rows []MatrixRow) (potential, observations int) {
	for _, row := range rows {
		if row.Group == "potential" { potential++ } else if row.Group == "observation" { observations++ }
	}
	return
}
