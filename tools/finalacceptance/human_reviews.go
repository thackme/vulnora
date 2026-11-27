package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
)

// Independent review decisions do not mutate or replace the original evidence.
// A decision must identify the exact finding and exact source byte digest.
type severityDecision struct {
	FindingID          string `json:"finding_id"`
	SourceFile         string `json:"source_file"`
	SourceSHA256       string `json:"source_sha256"`
	Category           string `json:"category"`
	Endpoint           string `json:"endpoint"`
	Decision           string `json:"decision"` // rated | retain_unrated
	ReviewedSeverity   string `json:"reviewed_severity,omitempty"`
	Reviewer           string `json:"reviewer"`
	ReviewedAt         string `json:"reviewed_at"`
	Rationale          string `json:"rationale"`
	DemonstratedEffect string `json:"demonstrated_effect"`
	ImpactLimitations  string `json:"impact_limitations"`
}
type requirementDecision struct {
	ID                      string `json:"id"`
	Decision                string `json:"decision"` // scoped_acceptance | evidence_reviewed | pending
	Reviewer                string `json:"reviewer"`
	ReviewedAt              string `json:"reviewed_at"`
	Rationale               string `json:"rationale"`
	EvidenceSource          string `json:"evidence_source"`
	EvidenceSHA256          string `json:"evidence_sha256"`
	MentorApprovalReference string `json:"mentor_approval_reference"`
}
type reviewFile struct {
	SchemaVersion int                   `json:"schema_version"`
	Severity      []severityDecision    `json:"severity_reviews"`
	Requirements  []requirementDecision `json:"requirement_reviews"`
}

var openRequirements = []string{"R2", "R3", "R4", "R7", "R8", "M3_patterns", "M5_exploitability", "dynamic_selection", "chaining", "real_world_compatibility"}

func sourceDigests(r report) map[string]string {
	out := make(map[string]string, len(r.Sources))
	for _, s := range r.Sources {
		out[s.File] = s.SHA256
	}
	return out
}
func templateFor(r report) reviewFile {
	t := reviewFile{SchemaVersion: 1}
	digests := sourceDigests(r)
	for _, id := range r.EvidenceIntegrity.ConfirmedMissingSeverity {
		var ix int
		if _, err := fmt.Sscanf(id, "confirmed:%d", &ix); err != nil || ix < 1 || ix > len(r.ConfirmedFindings) {
			continue
		}
		f := r.ConfirmedFindings[ix-1]
		t.Severity = append(t.Severity, severityDecision{FindingID: id, SourceFile: f.SourceFile, SourceSHA256: digests[f.SourceFile], Category: f.Category, Endpoint: f.Endpoint, Decision: "pending"})
	}
	for _, id := range openRequirements {
		t.Requirements = append(t.Requirements, requirementDecision{ID: id, Decision: "pending"})
	}
	return t
}
func writeReviewTemplate(path string, r report) error {
	b, err := json.MarshalIndent(templateFor(r), "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0600)
}
func validDate(s string) bool {
	if s == "" {
		return false
	}
	_, err := time.Parse("2006-01-02", s)
	return err == nil
}
func full(s string) bool { return len(strings.TrimSpace(s)) >= 8 }
func applyHumanReviews(out *result, r report, in reviewFile) {
	if in.SchemaVersion != 1 {
		out.ReviewChecks = append(out.ReviewChecks, add("review_schema", "failed", "Unsupported review schema"))
		out.Status = "automated_checks_failed"
		return
	}
	digests := sourceDigests(r)
	expected := templateFor(r)
	seenSeverity := map[string]bool{}
	completeSeverity := 0
	for _, e := range in.Severity {
		if seenSeverity[e.FindingID] {
			out.ReviewChecks = append(out.ReviewChecks, add(e.FindingID, "failed", "Duplicate severity review"))
			out.Status = "automated_checks_failed"
			continue
		}
		seenSeverity[e.FindingID] = true
		var ref *severityDecision
		for i := range expected.Severity {
			if expected.Severity[i].FindingID == e.FindingID {
				ref = &expected.Severity[i]
				break
			}
		}
		if ref == nil || e.SourceFile != ref.SourceFile || !strings.EqualFold(e.SourceSHA256, ref.SourceSHA256) || e.Category != ref.Category || e.Endpoint != ref.Endpoint || e.SourceSHA256 == "" || !strings.EqualFold(e.SourceSHA256, digests[e.SourceFile]) {
			out.ReviewChecks = append(out.ReviewChecks, add(e.FindingID, "failed", "Unrecognized finding or evidence source/hash mismatch"))
			out.Status = "automated_checks_failed"
			continue
		}
		validChoice := e.Decision == "retain_unrated" || (e.Decision == "rated" && (e.ReviewedSeverity == "informational" || e.ReviewedSeverity == "low" || e.ReviewedSeverity == "medium" || e.ReviewedSeverity == "high" || e.ReviewedSeverity == "critical"))
		if validChoice && full(e.Reviewer) && validDate(e.ReviewedAt) && full(e.Rationale) && full(e.DemonstratedEffect) && full(e.ImpactLimitations) {
			completeSeverity++
			out.ReviewChecks = append(out.ReviewChecks, add(e.FindingID, "reviewed", "Independent severity decision recorded; original source severity unchanged"))
		} else {
			out.ReviewChecks = append(out.ReviewChecks, add(e.FindingID, "review_required", "Review decision, reviewer, date, effect, limitations and rationale required"))
		}
	}
	if len(in.Severity) != len(expected.Severity) || completeSeverity != len(expected.Severity) {
		out.ReviewChecks = append(out.ReviewChecks, add("severity_review_completeness", "review_required", fmt.Sprintf("%d/%d missing-severity decisions reviewed", completeSeverity, len(expected.Severity))))
	} else {
		out.ReviewChecks = append(out.ReviewChecks, add("severity_review_completeness", "passed", fmt.Sprintf("All %d independent decisions documented; originals still unrated", completeSeverity)))
	}
	seenReq := map[string]bool{}
	completeReq := 0
	for _, e := range in.Requirements {
		if seenReq[e.ID] {
			out.ReviewChecks = append(out.ReviewChecks, add(e.ID, "failed", "Duplicate requirement decision"))
			out.Status = "automated_checks_failed"
			continue
		}
		seenReq[e.ID] = true
		known := false
		for _, id := range openRequirements {
			if e.ID == id {
				known = true
				break
			}
		}
		if !known {
			out.ReviewChecks = append(out.ReviewChecks, add(e.ID, "failed", "Unrecognized requirement"))
			out.Status = "automated_checks_failed"
			continue
		}
		if e.Decision == "pending" {
			out.ReviewChecks = append(out.ReviewChecks, add(e.ID, "review_required", "Requirement still pending"))
			continue
		}
		if e.Decision != "scoped_acceptance" && e.Decision != "evidence_reviewed" {
			out.ReviewChecks = append(out.ReviewChecks, add(e.ID, "failed", "Unsupported decision"))
			out.Status = "automated_checks_failed"
			continue
		}
		valid := full(e.Reviewer) && validDate(e.ReviewedAt) && full(e.Rationale) && full(e.MentorApprovalReference) && e.EvidenceSource != "" && e.EvidenceSHA256 != "" && strings.EqualFold(e.EvidenceSHA256, digests[e.EvidenceSource])
		if valid {
			completeReq++
			out.ReviewChecks = append(out.ReviewChecks, add(e.ID, "reviewed", "Documented mentor signoff and linked source digest; decision is review-attested, not independently verified"))
		} else {
			out.ReviewChecks = append(out.ReviewChecks, add(e.ID, "review_required", "Reviewer/date/rationale, mentor approval and matching evidence hash required"))
		}
	}
	out.ReviewStatus = "review_required"
	if completeSeverity == len(expected.Severity) && completeReq == len(openRequirements) && len(seenReq) == len(openRequirements) && out.Status != "automated_checks_failed" {
		out.ReviewStatus = "documented_scoped_acceptance"
	}
	// Human approval cannot establish conditions not tested: do not silently change
	// the vulnerability areas, original test results, or overall release status.
}
