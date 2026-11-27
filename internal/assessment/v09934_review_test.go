package assessment

import (
	"testing"
	"strings"
)

func TestV09934AdvisoryReview(t *testing.T) {
	p := testReport(t,t.TempDir(),"advisory.json",`{"target":"http://127.0.0.1/","status":"completed","advisory_assessments":[{"id":"CVE-FIXTURE-1","version_status":"unknown","exposure_status":"not_assessed"},{"id":"CVE-FIXTURE-2","version_status":"upstream_affected_range","exposure_status":"potential","conditions_unverified":["runtime condition"]},{"id":"CVE-FIXTURE-3","version_status":"upstream_fixed_range","exposure_status":"not_demonstrated"}]}`)
	r,err := BuildUnifiedReport([]string{p},"")
	if err != nil { t.Fatal(err) }
	if len(r.AdvisoryReview)!=3 || len(r.Confirmed)!=0 { t.Fatalf("unexpected report: %+v",r) }
	want := []string{"applicability_review_required","runtime_prerequisite_review_required","upstream_range_only_vendor_review_required"}
	for i,row := range r.AdvisoryReview { if row.Decision!=want[i] || row.Source!="advisory.json" { t.Fatalf("unexpected row: %+v",row) } }
	if !strings.Contains(r.Markdown(),want[1]) { t.Fatal("review missing from Markdown") }
}

func TestV09934RiskReview(t *testing.T) {
	r := UnifiedReport{Confirmed:[]EvidenceEntry{{Category:"fixture"}},Potential:[]EvidenceEntry{{Category:"potential",Severity:"high"}},NegativeControls:[]EvidenceEntry{{Category:"negative"}}}
	q := r.IntegrityReview().RiskReviewQueue
	if len(q)!=2 || q[0].RiskLevel!="not_rated" || q[1].RiskLevel!="provisional_high" { t.Fatalf("unexpected risk queue: %+v",q) }
	if !strings.Contains(strings.Join(q[0].RequiredReviews,","),"source_severity") || !strings.Contains(strings.Join(q[1].RequiredReviews,","),"validate_finding") { t.Fatal("missing review gaps") }
}
