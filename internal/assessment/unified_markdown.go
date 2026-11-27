package assessment

import (
	"fmt"
	"os"
	"strings"
)

func cleanCell(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "`", "'")
	// Markdown renderers may interpret raw HTML from untrusted scan evidence.
	s = strings.ReplaceAll(s, "&", "&amp;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	if s == "" {
		return "Not specified"
	}
	return s
}

// Markdown produces a human-readable evidence summary, not a full pentest report.
func (r UnifiedReport) Markdown() string {
	var b strings.Builder
	b.WriteString("# Vulnora: Unified PHP Assessment Evidence Summary\n\n")
	if r.GeneratorVersion != "" {
		fmt.Fprintf(&b, "**Generator:** Vulnora v%s | **Generated (UTC):** %s\n\n", r.GeneratorVersion, r.GeneratedAt)
	}
	b.WriteString("**Mode:** Offline aggregation of existing assessment reports. **No new scans or exploitation performed.**\n\n")
	fmt.Fprintf(&b, "Source reports: %d | Confirmed findings: %d | Potential findings: %d | Observations: %d | Negative controls: %d | Manual evidence: %d\n\n", len(r.Sources), len(r.Confirmed), len(r.Potential), len(r.Observations), len(r.NegativeControls), len(r.ManualEvidence))
	summary := r.SubmissionSummary()
	b.WriteString("## Executive summary\n\n" + summary.ExecutiveSummary + "\n\n")
	b.WriteString("## Security findings\n\nOnly confirmed and potential findings appear in this section. Severity is source-reported, a confirmed vulnerability does not automatically imply demonstrated exploitation.\n\n")
	b.WriteString("### Findings summary\n\n| ID | Finding | Status | Severity | Exploitability | CVSS |\n|---|---|---|---|---|---|\n")
	for _, m := range r.Matrix() {
		if m.Group != "confirmed" && m.Group != "potential" {
			continue
		}
		cvssSummary := "Not scored"
		if m.CVSS != nil {
			cvssSummary = fmt.Sprintf("%.1f (v%s)", m.CVSS.Score, m.CVSS.Version)
			if m.CVSS.RatingType == "conditional_scenario_not_verified_impact" {
				cvssSummary += "†"
			}
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n", cleanCell(m.Reference), cleanCell(m.Category), cleanCell(m.Classification), cleanCell(m.Severity), cleanCell(m.ExploitabilityAssessment), cleanCell(cvssSummary))
	}
	b.WriteString("\nPublished CVE scores are advisory references. † marks a hypothetical CVSS scenario based on explicit assumptions, NOT confirmed impact or exploitability.\n\n")
	findings := 0
	for _, m := range r.Matrix() {
		if m.Group != "confirmed" && m.Group != "potential" {
			continue
		}
		findings++
		fmt.Fprintf(&b, "### %s — %s\n\n", cleanCell(m.Reference), cleanCell(m.Category))
		fmt.Fprintf(&b, "**Classification:** %s | **Severity:** %s | **Risk:** %s | **Confidence:** %s | **Exploitability:** %s\n\n", cleanCell(m.Classification), cleanCell(m.Severity), cleanCell(m.RiskLevel), cleanCell(m.Confidence), cleanCell(m.ExploitabilityAssessment))
		cvssText := "Not scored — no complete, source-attributed scoring vector supplied"
		if m.CVSS != nil {
			cvssText = fmt.Sprintf("%.1f (v%s); %s; source: %s; observed: %s; assumed metrics: %s", m.CVSS.Score, m.CVSS.Version, m.CVSS.Vector, m.CVSS.Source, m.CVSS.ObservedEvidence, m.CVSS.Assumptions)
		}
		fmt.Fprintf(&b, "**CVSS:** %s\n\n", cleanCell(cvssText))
		if m.VerifiedEffect != "" {
			broader := "not established beyond the source-described bounded effect; no broader exploitability is demonstrated"
			if m.ExploitabilityStatus == "not_established" {
				broader = "not_established beyond the authorized bounded test"
			}
			fmt.Fprintf(&b, "**Verified bounded effect:** %s\n\n**Broader exploitability:** %s\n\n", cleanCell(m.VerifiedEffect), broader)
		}
		if m.VerifiedEffect != "" {
			fmt.Fprintf(&b, "**Description and assessment:** %s\n\n", cleanCell(m.ConfidenceBasis))
		}
		fmt.Fprintf(&b, "**Endpoint:** %s\n\n**Evidence:** %s\n\n**Exploitability detail:** %s\n\n**Risk explanation:** %s\n\n**Impact scope:** %s\n\n**Remediation:** %s\n\n**Limitations:** %s\n\n", cleanCell(m.Endpoint), cleanCell(m.Evidence), cleanCell(m.Exploitability), cleanCell(m.RiskBasis), cleanCell(m.ImpactScope), cleanCell(m.Remediation), cleanCell(m.Limitations))
	}
	if findings == 0 {
		b.WriteString("No confirmed or potential findings in the supplied reports.\n\n")
	}
	b.WriteString("## Technical appendix — supporting observations, controls and tests\n\nThe sections below are supporting assessment details, not additional vulnerabilities.\n\n")
	b.WriteString("## Vulnerability coverage by source\n\nOnly recorded evidence is represented; missing categories are not assessed by this summary.\n\n| Source | Security level | Category | Outcomes | References |\n|---|---|---|---|---|\n")
	for _, c := range summary.Coverage {
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", cleanCell(c.Source), cleanCell(c.SecurityLevel), cleanCell(c.Category), cleanCell(strings.Join(c.Outcomes, ", ")), cleanCell(strings.Join(c.EvidenceReferences, ", ")))
	}
	b.WriteString("\n## Remediation priorities\n\nConfirmed findings first, then validate potential findings; source severity orders each group.\n\n| Reference | Priority | Category | Severity | Action |\n|---|---|---|---|---|\n")
	for _, p := range summary.Remediation {
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", cleanCell(p.Reference), cleanCell(p.Priority), cleanCell(p.Category), cleanCell(p.Severity), cleanCell(p.Action))
	}
	b.WriteString("\n")
	b.WriteString("## Workflow execution outcomes\n\n")
	b.WriteString("Each row is retained from its source report. Skipped and inconclusive outcomes do not establish vulnerability absence.\n\n")
	b.WriteString("| Source | Workflow ID | Outcome | Reason | Findings | Parameter assessments |\n")
	b.WriteString("|---|---|---|---|---:|---:|\n")

	for _, item := range r.WorkflowOutcomes {
		fmt.Fprintf(
			&b,
			"| %s | %s | %s | %s | %d | %d |\n",
			cleanCell(item.SourceFile),
			cleanCell(item.ID),
			cleanCell(item.Outcome),
			cleanCell(item.Reason),
			item.Findings,
			item.ParameterAssessments,
		)
	}

	b.WriteString("\n")
	b.WriteString("## Assessment sources\n\n| Report | Target | Security | Assessment | Authentication |\n|---|---|---|---|---|\n")
	for _, s := range r.Sources {
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", cleanCell(s.File), cleanCell(s.Target), cleanCell(s.SecurityLevel), cleanCell(s.Assessment), cleanCell(s.Authentication))
	}
	b.WriteString("\n")
	review := r.IntegrityReview()
	fmt.Fprintf(&b, "## Evidence integrity review\n\nConfirmed rows needing severity review: %d. %s\n\n| Source | SHA-256 |\n|---|---|\n", len(review.MissingSeverity), review.Note)
	for _, s := range r.Sources {
		fmt.Fprintf(&b, "| %s | %s |\n", cleanCell(s.File), cleanCell(s.SHA256))
	}
	b.WriteString("\n| Source | Negative control rows |\n|---|---|\n")
	for _, c := range review.NegativeControlsBySource {
		fmt.Fprintf(&b, "| %s | %d |\n", cleanCell(c.Source), c.Count)
	}
	b.WriteString("\n## Application compatibility metadata\n\nThese counts summarize recorded discovery and parameter-assessment metadata, not executed compatibility tests.\n\n| Source | Target | GET forms | POST forms | GET assessments | POST assessments | Scope |\n|---|---|---:|---:|---:|---:|---|\n")
	for _, c := range r.CompatibilityReview {
		fmt.Fprintf(&b, "| %s | %s | %d | %d | %d | %d | %s |\n", cleanCell(c.Source), cleanCell(c.Target), c.GETForms, c.POSTForms, c.GETAssessments, c.POSTAssessments, cleanCell(c.Status))
	}
	b.WriteString("\n## Advisory applicability review\n\nSource-only advisory triage; no new applicability or exploitability claim.\n\n| CVE | Source | Target | Version / exposure | Severity / confidence | Review decision | Reason / conditions | References / remediation |\n|---|---|---|---|---|---|---|---|---|\n")
	for _, a := range r.AdvisoryReview {
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s | %s |\n", cleanCell(a.ID), cleanCell(strings.Join(a.Sources, ", ")), cleanCell(a.Target), cleanCell(a.VersionStatus+" / "+a.ExposureStatus), cleanCell(a.Severity+" / "+a.Confidence), cleanCell(a.Decision), cleanCell(a.Reason+"; "+strings.Join(a.Conditions, "; ")), cleanCell(strings.Join(a.References, "; ")+"; "+a.Remediation))
	}
	b.WriteString("\n## Risk review queue\n\nNo missing evidence is replaced with an assumed rating.\n\n| Reference | Category | Endpoint | Source | Risk | Required reviews |\n|---|---|---|---|---|---|---|\n")
	for _, q := range review.RiskReviewQueue {
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n", cleanCell(q.Reference), cleanCell(q.Category), cleanCell(q.Endpoint), cleanCell(q.Sources), cleanCell(q.RiskLevel), cleanCell(strings.Join(q.RequiredReviews, ", ")))
	}
	b.WriteString("\n")
	sections := []struct {
		heading string
		entries []EvidenceEntry
	}{
		{"Confirmed findings (source-classified)", r.Confirmed},
		{"Potential findings", r.Potential},
		{"Observations and unconfirmed results", r.Observations},
		{"Negative controls and non-demonstrations", r.NegativeControls},
		{"Operator-attested manual evidence (not automated)", r.ManualEvidence},
	}
	for _, s := range sections {
		b.WriteString("## " + s.heading + "\n\n")
		if len(s.entries) == 0 {
			b.WriteString("No entries in the supplied reports.\n\n")
			continue
		}
		b.WriteString("| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |\n|---|---|---|---|---|---|\n")
		for _, e := range s.entries {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n", cleanCell(e.Category), cleanCell(e.Classification), cleanCell(strings.Join(e.SourceFiles, ", ")), cleanCell(e.Endpoint), cleanCell(e.Evidence), cleanCell(e.Exploitability))
		}
		b.WriteString("\n")
	}
	b.WriteString("## Vulnerability and exploitability matrix\n\n")
	b.WriteString("Severity is source-reported; risk is a qualitative evidence-scoped review level, not CVSS. Potential levels are provisional. Confidence is an evidence label. OWASP Top 10:2025 mappings are indicative.\n\n")
	b.WriteString("| Reference | Category | Severity | Risk level | Confidence | CWE | OWASP | Exploitability / impact scope | Remediation |\n|---|---|---|---|---|---|---|---|---|\n")
	for _, m := range r.Matrix() {
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s | %s | %s |\n", cleanCell(m.Reference), cleanCell(m.Category), cleanCell(m.Severity), cleanCell(m.RiskLevel), cleanCell(m.Confidence+"; "+m.ConfidenceBasis), cleanCell(m.CWE), cleanCell(m.OWASP), cleanCell(m.ExploitabilityStatus+"; "+m.Exploitability+"; "+m.ImpactScope), cleanCell(m.Remediation))
	}
	b.WriteString("\n## Scope and interpretation\n\n")
	for _, s := range r.Limitations {
		b.WriteString("- " + s + "\n")
	}
	b.WriteString("\n**Review requirement:** Verify authorization, target boundaries, evidence artifacts, severity and remediation before presenting this summary as a formal penetration testing report.\n")
	return b.String()
}
func WriteMarkdown(path string, r UnifiedReport) error {
	return os.WriteFile(path, []byte(r.Markdown()), 0600)
}
