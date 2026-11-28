package assessment

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestV09935ConsolidateMatchingAdvisoriesPreservesSources(t *testing.T) {
	dir := t.TempDir()
	contents := `{"target":"http://127.0.0.1:8080/","status":"completed","advisory_assessments":[{"id":"CVE-FIXTURE-1","version_status":"upstream_fixed_range","exposure_status":"not_demonstrated","references":["https://example.invalid/a"]}]}`
	a := testReport(t, dir, "a.json", contents)
	b := testReport(t, dir, "b.json", contents)
	report, err := BuildUnifiedReport([]string{a, b}, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(report.AdvisoryReview) != 1 {
		t.Fatalf("expected one review row, got %+v", report.AdvisoryReview)
	}
	row := report.AdvisoryReview[0]
	if len(row.Sources) != 2 || row.Sources[0] != "a.json" || row.Sources[1] != "b.json" || row.Decision != "upstream_range_only_vendor_review_required" {
		t.Fatalf("source provenance lost: %+v", row)
	}
	if !strings.Contains(report.Markdown(), "a.json, b.json") {
		t.Fatal("Markdown lacks both sources")
	}
	out := filepath.Join(dir, "report.html")
	if err := WriteHTML(out, report); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "Consolidated advisory applicability review") ||
		!strings.Contains(string(data), "<th>Source count</th>") ||
		!strings.Contains(string(data), "<td>CVE-FIXTURE-1</td><td>upstream_fixed_range</td><td>not_demonstrated</td><td>upstream_range_only_vendor_review_required</td><td>2</td>") {
		t.Fatal("HTML missing anonymized grouped source count")
	}
	if strings.Contains(string(data), "a.json") || strings.Contains(string(data), "b.json") {
		t.Fatal("HTML exposed source filenames; provenance belongs in JSON/Markdown")
	}
}
func TestV09935ConflictingAdvisoryEvidenceIsNotCollapsed(t *testing.T) {
	dir := t.TempDir()
	a := testReport(t, dir, "a.json", `{"target":"http://127.0.0.1:8080/","status":"completed","advisory_assessments":[{"id":"CVE-FIXTURE-1","version_status":"unknown","exposure_status":"not_assessed"}]}`)
	b := testReport(t, dir, "b.json", `{"target":"http://127.0.0.1:8080/","status":"completed","advisory_assessments":[{"id":"CVE-FIXTURE-1","version_status":"upstream_fixed_range","exposure_status":"not_demonstrated"}]}`)
	r, err := BuildUnifiedReport([]string{a, b}, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(r.AdvisoryReview) != 2 {
		t.Fatalf("conflict lost: %+v", r.AdvisoryReview)
	}
}
func TestV09935OfflineCompatibilityMetadata(t *testing.T) {
	p := testReport(t, t.TempDir(), "forms.json", `{"target":"http://127.0.0.1:8080/","status":"completed","forms":[{"method":"GET","action":"http://127.0.0.1:8080/search.php"},{"method":"POST","action":"http://127.0.0.1:8080/login.php"}],"parameter_assessments":[{"method":"GET","url":"http://127.0.0.1:8080/search.php","parameter":"q","outcome":"not_observed"}]}`)
	r, err := BuildUnifiedReport([]string{p}, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(r.CompatibilityReview) != 1 {
		t.Fatal("missing compatibility data")
	}
	c := r.CompatibilityReview[0]
	if c.GETForms != 1 || c.POSTForms != 1 || c.GETAssessments != 1 || c.POSTAssessments != 0 || c.Status != "metadata_only" {
		t.Fatalf("unexpected compatibility row: %+v", c)
	}
}
