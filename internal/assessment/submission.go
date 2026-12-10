package assessment

import (
	"fmt"
	"net/url"
	"sort"
	"strings"
)

type CoverageRow struct {
	Source string `json:"source"`
	Target string `json:"target"`
	SecurityLevel string `json:"security_level,omitempty"`
	Category string `json:"category"`
	EvidenceReferences []string `json:"evidence_references"`
	Outcomes []string `json:"outcomes"`
}

type RemediationPriority struct {
	Reference string `json:"reference"`
	Priority string `json:"priority"`
	Category string `json:"category"`
	Severity string `json:"severity"`
	RiskLevel string `json:"risk_level"`
	Action string `json:"action"`
	Source string `json:"source"`
}

type SubmissionSummary struct {
	ExecutiveSummary string `json:"executive_summary"`
	Coverage []CoverageRow `json:"coverage"`
	Remediation []RemediationPriority `json:"remediation_priorities"`
}

// Classify dedicated lab evidence by its explicit endpoint, not filenames.
func dedicatedCategory(endpoint string) string {
	u, err := url.Parse(endpoint)
	if err != nil { return "DVWA assessment" }
	switch strings.TrimSuffix(u.Path, "/") {
	case "/dvwa/vulnerabilities/exec":
		return "Command injection"
	case "/dvwa/vulnerabilities/sqli":
		return "SQL injection"
	case "/dvwa/vulnerabilities/xss_r":
		return "Reflected XSS"
	default:
		return "DVWA assessment"
	}
}

func (r UnifiedReport) SubmissionSummary() SubmissionSummary {
	_, advisoryRows, _, applicationPotential := reportPresentationRows(r.Matrix())
	result := SubmissionSummary{
		ExecutiveSummary: fmt.Sprintf("Offline review of %d supplied completed reports: %d source-confirmed findings, %d potential application findings, %d runtime and component advisory reviews, %d observations, %d scoped negative controls and %d operator-attested evidence entries. Results are limited to the supplied assessments; no new requests or tests were performed.", len(r.Sources), len(r.Confirmed), applicationPotential, len(advisoryRows), len(r.Observations), len(r.NegativeControls), len(r.ManualEvidence)),
		Coverage: []CoverageRow{}, Remediation: []RemediationPriority{},
	}
	matrix := r.Matrix()
	// Match original structured source identities, never split display strings.
	entries := []EvidenceEntry{}
	for _, group := range [][]EvidenceEntry{r.Confirmed, r.Potential, r.Observations, r.NegativeControls, r.ManualEvidence} {
		entries = append(entries, group...)
	}
	for _, source := range r.Sources {
		index := map[string]int{}
		for i, e := range entries {
			if matrix[i].Group == "manual" { continue }
			matched := e.SourceFile == source.File
			for _, f := range e.SourceFiles { if f == source.File { matched = true } }
			if !matched { continue }
			row, ok := index[e.Category]
			if !ok {
				row = len(result.Coverage)
				index[e.Category] = row
				result.Coverage = append(result.Coverage, CoverageRow{Source:source.File, Target:source.Target, SecurityLevel:source.SecurityLevel, Category:e.Category})
			}
			c := &result.Coverage[row]
			c.EvidenceReferences = append(c.EvidenceReferences, matrix[i].Reference)
			c.Outcomes = append(c.Outcomes, e.Classification)
		}
		if len(index) == 0 {
			result.Coverage = append(result.Coverage, CoverageRow{Source:source.File, Target:source.Target, SecurityLevel:source.SecurityLevel, Category:"No categorized evidence supplied", EvidenceReferences:[]string{}, Outcomes:[]string{"coverage_unknown"}})
		}
	}
	for _, m := range matrix {
		var priority string
		switch m.Group {
		case "confirmed": priority = "1 — Address confirmed finding"
		case "potential": priority = "2 — Validate potential finding"
		default: continue
		}
		action := m.Remediation
		if action == "" { action = "Review original evidence and determine appropriate remediation." }
		result.Remediation = append(result.Remediation, RemediationPriority{Reference:m.Reference, Priority:priority, Category:m.Category, Severity:m.Severity, RiskLevel:m.RiskLevel, Action:action, Source:m.Sources})
	}
	rank := func(severity string) int {
		switch strings.ToLower(severity) {
		case "critical": return 0
		case "high": return 1
		case "medium": return 2
		case "low": return 3
		case "info", "informational": return 4
		default: return 5
		}
	}
	sort.SliceStable(result.Remediation, func(i,j int) bool {
		a,b := result.Remediation[i],result.Remediation[j]
		if a.Priority != b.Priority { return a.Priority < b.Priority }
		return rank(a.Severity) < rank(b.Severity)
	})
	return result
}
