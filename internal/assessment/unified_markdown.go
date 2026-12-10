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
	_, sourceAdvisories, _, sourceApplicationPotential := reportPresentationRows(r.Matrix())
	fmt.Fprintf(&b, "Source reports: %d | Confirmed findings: %d | Potential application findings: %d | Runtime and component advisory reviews: %d | Observations: %d | Negative controls: %d | Manual evidence: %d\n\n", len(r.Sources), len(r.Confirmed), sourceApplicationPotential, len(sourceAdvisories), len(r.Observations), len(r.NegativeControls), len(r.ManualEvidence))
	summary := r.SubmissionSummary()
	b.WriteString("## Executive summary\n\n" + summary.ExecutiveSummary + "\n\n")
	rows := r.Matrix()
	findings, advisories, _, applicationPotential := reportPresentationRows(rows)
	fmt.Fprintf(&b, "## Security findings\n\nConfirmed findings: %d | Potential application findings: %d | Runtime and component advisory reviews: %d\n\n", len(r.Confirmed), applicationPotential, len(advisories))
	advisoryPotential, advisoryObservations := advisoryPresentationCounts(advisories)
	fmt.Fprintf(&b, "The source contains %d potential entries in total. The advisory section presents %d potential applicability assessments and %d inventory observations. Source JSON classifications and scores have not changed. A confirmed bounded effect does not establish unrestricted exploitation.\n\n", len(r.Potential), advisoryPotential, advisoryObservations)
	b.WriteString("### Findings summary\n\n| ID | Finding and location | Status | Severity | Exploitability | CVSS |\n|---|---|---|---|---|---|\n")
	for i, m := range findings {
		cvssSummary := "Not scored"
		if m.CVSS != nil {
			cvssSummary = fmt.Sprintf("%.1f (v%s)", m.CVSS.Score, m.CVSS.Version)
			if m.CVSS.RatingType == "conditional_scenario_not_verified_impact" {
				cvssSummary += "†"
			}
		}
		location := reportFindingLocation(m.Endpoint, m.Parameter)
		fmt.Fprintf(&b, "| F-%02d | %s (%s) | %s | %s | %s | %s |\n", i+1, cleanCell(m.Category), cleanCell(location), cleanCell(m.Classification), cleanCell(m.Severity), cleanCell(m.ExploitabilityAssessment), cleanCell(cvssSummary))
	}
	b.WriteString("\n† marks a hypothetical CVSS scenario with unverified impact assumptions. Published CVE scores are advisory references, not proof of target exploitability; version-only advisories are shown separately. CWE labels are indicative and do not add evidence of exploitability.\n\n")
	for i, m := range findings {
		fmt.Fprintf(&b, "### F-%02d — %s\n\n", i+1, cleanCell(m.Category))
		fmt.Fprintf(&b, "**Location:** %s\n\n", cleanCell(reportFindingLocation(m.Endpoint, m.Parameter)))
		fmt.Fprintf(&b, "**Classification:** %s | **Severity:** %s | **Risk:** %s | **Confidence:** %s | **Exploitability:** %s\n\n", cleanCell(m.Classification), cleanCell(m.Severity), cleanCell(m.RiskLevel), cleanCell(m.Confidence), cleanCell(m.ExploitabilityAssessment))
		cvssText := "Not scored"
		if m.CVSS == nil && m.CVSSNotScoredReason != "" {
			cvssText += " — " + m.CVSSNotScoredReason
		}
		if m.CVSS != nil {
			cvssText = fmt.Sprintf("%.1f (v%s); %s; source: %s; observed: %s; assumed metrics: %s", m.CVSS.Score, m.CVSS.Version, m.CVSS.Vector, m.CVSS.Source, m.CVSS.ObservedEvidence, m.CVSS.Assumptions)
		}
		fmt.Fprintf(&b, "**CVSS:** %s\n\n", cleanCell(cvssText))
		cweText := cweLabel(m.CWE)
		if cweText == "" {
			cweText = "Not assigned (insufficient evidence for a specific weakness mapping)"
		}
		fmt.Fprintf(&b, "**CWE:** %s\n\n", cleanCell(cweText))
		owaspText := m.OWASP
		if owaspText == "" {
			owaspText = "Not assigned"
		}
		fmt.Fprintf(&b, "**OWASP Top 10:2025:** %s\n\n", cleanCell(owaspText))
		if m.VerifiedEffect != "" {
			broader := "not established beyond the source-described bounded effect; no broader exploitability is demonstrated"
			if m.ExploitabilityStatus == "not_established" {
				broader = "not_established beyond the authorized bounded test"
			}
			fmt.Fprintf(&b, "**Verified bounded effect:** %s\n\n**Broader exploitability:** %s\n\n", cleanCell(m.VerifiedEffect), broader)
		}
		fmt.Fprintf(&b, "**Endpoint:** %s\n\n**Evidence:** %s\n\n**Impact and exploitability:** %s\n\n**Remediation:** %s\n\n**Verification limitations:** %s\n\n**Source reference:** %s (%s)\n\n", cleanCell(m.Endpoint), cleanCell(m.Evidence), cleanCell(conciseFindingImpact(m)), cleanCell(m.Remediation), cleanCell(m.Limitations), cleanCell(m.Reference), cleanCell(m.Sources))
	}
	if len(findings) == 0 {
		b.WriteString("No confirmed or potential application findings in the supplied reports.\n\n")
	}

	if len(advisories) > 0 {
		b.WriteString("## Runtime and component advisory applicability — not a verified target vulnerability\n\n")
		b.WriteString("These source-potential entries reflect upstream version ranges, not proven vulnerable runtime conditions. Published severity and CVSS are advisory metadata. Confirm interpreter build, vendor backports, SAPI and prerequisites before assessing target risk.\n\n")
		for i, m := range advisories {
			fmt.Fprintf(&b, "### Advisory A-%02d — %s\n\n", i+1, cleanCell(m.Category))
			fmt.Fprintf(&b, "**Source classification:** %s | **Published severity:** %s | **Target exploitability:** Not established\n\n", cleanCell(m.Classification), cleanCell(m.Severity))
			if m.CVSS != nil {
				fmt.Fprintf(&b, "**Published CVSS:** %.1f (v%s) | **Vector:** %s | **Source:** %s\n\n", m.CVSS.Score, cleanCell(m.CVSS.Version), cleanCell(m.CVSS.Vector), cleanCell(m.CVSS.Source))
			} else {
				b.WriteString("**Published CVSS:** Not scored\n\n")
			}
			if m.CWE != "" { fmt.Fprintf(&b, "**CWE:** %s | **OWASP:** %s\n\n", cleanCell(cweLabel(m.CWE)), cleanCell(m.OWASP)) }
			fmt.Fprintf(&b, "**Advisory evidence:** %s\n\n**Assessed target:** %s\n\n**Unverified prerequisites:** %s\n\n**Remediation guidance:** %s\n\n**Source reference:** %s (%s)\n\n", cleanCell(m.Evidence), cleanCell(m.Endpoint), cleanCell(m.Limitations), cleanCell(m.Remediation), cleanCell(m.Reference), cleanCell(m.Sources))
		}
	}

	if len(r.NativeR2LabReviews) != 0 {
		b.WriteString("## R2 native laboratory verification — independent of the scanned deployment\n\n")
		for _, item := range r.NativeR2LabReviews {
			fmt.Fprintf(&b, "**Lab status:** %s | **Checks:** %d/%d | **Evidence artifacts:** %d/%d\n\n", cleanCell(item.Status), item.ChecksPassed, item.ChecksTotal, item.ArtifactsVerified, item.ArtifactsTotal)
			fmt.Fprintf(&b, "**Observed effect:** %s\n\n**Manifest SHA-256:** %s\n\n**Evidence directory:** %s\n\n**Limitations:** %s\n\n", cleanCell(item.ObservedEffect), cleanCell(item.ManifestSHA256), cleanCell(item.EvidenceDirectory), cleanCell(item.Limitations))
		}
	}
	if len(r.R3Assessments) > 0 {
		b.WriteString("## File upload assessment (R3) — observations, not confirmed vulnerabilities\n\n")
		b.WriteString("These rows preserve authorized upload workflow outcomes; acceptance or retrieval does not by itself prove executable PHP upload or exploitation. No new requests were made during report generation.\n\n")
		b.WriteString("| Source | Workflow | Endpoint / parameter | Outcome | Evidence and limits | Authentication | Security level |\n|---|---|---|---|---|---|---|\n")
		for _, item := range r.R3Assessments {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s |\n",
				cleanCell(item.SourceFile), cleanCell(item.Workflow),
				cleanCell(reportFindingLocation(item.Endpoint, item.Parameter)),
				cleanCell(item.Outcome), cleanCell(item.Reason),
				cleanCell(humanAssessmentLabel(item.Authentication)), cleanCell(item.SecurityLevel))
		}
		b.WriteString("\n")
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
