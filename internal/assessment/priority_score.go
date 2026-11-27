package assessment

import (
	"fmt"
	"math"
	"strings"
)

// PriorityScore is Vulnora's transparent triage index, NOT CVSS, exploit
// probability, or a validated impact measurement. It is calculated from the
// source severity and evidence classification already stored in the scan JSON.
// Missing severity is never silently assigned a score.
type PriorityScore struct {
	Value       float64 `json:"value"`
	Scale       string  `json:"scale"`
	Model       string  `json:"model"`
	Basis       string  `json:"basis"`
	Provisional bool    `json:"provisional"`
}

const PriorityScoringModel = "vulnora-priority-v1"

func calculatePriorityScore(group, severity, boundedEffect string) *PriorityScore {
	// Do not assign vulnerability scores to workflow logs, observations,
	// inconclusive tests or negative controls.
	if group != "confirmed" && group != "potential" {
		return nil
	}
	normalized := strings.ToLower(strings.TrimSpace(severity))
	base := 0.0
	switch normalized {
	case "critical":
		base = 9.0
	case "high":
		base = 7.5
	case "medium":
		base = 5.5
	case "low":
		base = 3.0
	case "info", "informational":
		base = 1.0
	default:
		return nil
	}
	multiplier := 1.0
	if group == "potential" {
		multiplier = 0.65
	}
	bonus := 0.0
	if group == "confirmed" && strings.TrimSpace(boundedEffect) != "" {
		bonus = 0.5
	}
	value := math.Round(math.Min(10.0, base*multiplier+bonus)*10) / 10
	basis := fmt.Sprintf("source severity=%s (base %.1f); classification=%s (factor %.2f)", normalized, base, group, multiplier)
	if bonus > 0 {
		basis += "; documented bounded effect (+0.5); broader exploitation not inferred"
	}
	if group == "potential" {
		basis += "; provisional until independently verified"
	}
	return &PriorityScore{Value: value, Scale: "0-10", Model: PriorityScoringModel, Basis: basis, Provisional: group == "potential"}
}
