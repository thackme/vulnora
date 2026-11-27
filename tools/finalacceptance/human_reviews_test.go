package main

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
)

func fixtureReview() (report, reviewFile) {
	hash := fmt.Sprintf("%x", sha256.Sum256([]byte("source")))
	r := report{Sources: []source{{File: "sql.json", SHA256: hash}}}
	r.EvidenceIntegrity.ConfirmedMissingSeverity = []string{"confirmed:1"}
	r.ConfirmedFindings = []finding{{Category: "SQL injection", Endpoint: "http://127.0.0.1/dvwa", SourceFile: "sql.json", Severity: "unrated"}}
	return r, templateFor(r)
}
func TestReviewTemplateBoundToOriginalSource(t *testing.T) {
	r, v := fixtureReview()
	if len(v.Severity) != 1 || v.Severity[0].SourceSHA256 != r.Sources[0].SHA256 || len(v.Requirements) != len(openRequirements) {
		t.Fatalf("incorrect review template: %#v", v)
	}
}
func TestHumanReviewDoesNotAutoApprove(t *testing.T) {
	r, v := fixtureReview()
	out := result{Status: "review_required"}
	applyHumanReviews(&out, r, v)
	if out.Status != "review_required" || out.ReviewStatus != "review_required" {
		t.Fatal("blank review cannot approve")
	}
}
func TestHumanReviewRejectsChangedSourceAndDuplicates(t *testing.T) {
	r, v := fixtureReview()
	v.Severity[0].SourceSHA256 = strings.Repeat("0", 64)
	out := result{Status: "review_required"}
	applyHumanReviews(&out, r, v)
	if out.Status != "automated_checks_failed" {
		t.Fatal("changed source hash must fail")
	}
	v = templateFor(r)
	v.Severity = append(v.Severity, v.Severity[0])
	out = result{Status: "review_required"}
	applyHumanReviews(&out, r, v)
	if out.Status != "automated_checks_failed" {
		t.Fatal("duplicate finding decision must fail")
	}
}
func TestValidHumanDecisionsKeepOriginalsAndScope(t *testing.T) {
	r, v := fixtureReview()
	s := &v.Severity[0]
	s.Decision = "retain_unrated"
	s.Reviewer = "Authorized reviewer"
	s.ReviewedAt = "2026-11-23"
	s.Rationale = "Verified effect does not support a reliable deployment severity"
	s.DemonstratedEffect = "Boolean query result was changed"
	s.ImpactLimitations = "No data exfiltration was demonstrated"
	for i := range v.Requirements {
		e := &v.Requirements[i]
		e.Decision = "scoped_acceptance"
		e.Reviewer = "Authorized mentor"
		e.ReviewedAt = "2026-11-23"
		e.Rationale = "Approved the documented laboratory scope only"
		e.EvidenceSource = "sql.json"
		e.EvidenceSHA256 = r.Sources[0].SHA256
		e.MentorApprovalReference = "Signed written review record 2026-11-23"
	}
	out := result{Status: "review_required"}
	applyHumanReviews(&out, r, v)
	if out.ReviewStatus != "documented_scoped_acceptance" || out.Status != "review_required" {
		t.Fatalf("incorrect acceptance state %#v", out)
	}
	if r.ConfirmedFindings[0].Severity != "unrated" {
		t.Fatal("original finding mutated")
	}
}
