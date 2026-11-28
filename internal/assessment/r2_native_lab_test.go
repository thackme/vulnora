package assessment

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNativeLabIsReportedWithoutTargetFindingPromotion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scan.json")
	raw := `{
		"target":"http://127.0.0.1:18136/runtime.php",
		"status":"completed",
		"r2_native_lab":{
			"status":"verified_in_isolated_lab",
			"decision":"diagnostic_native_uaf_affected_fixed_comparison_passed",
			"affected_php":"8.3.36",
			"fixed_php":"8.3.37",
			"checks_passed":14,
			"checks_total":14,
			"artifacts_verified":8,
			"artifacts_total":8,
			"manifest_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			"evidence_directory":"demo-results/r2-native-lab-test",
			"observed_effect":"ASan heap-use-after-free in an isolated test",
			"target_exploitability":"not_established",
			"reason":"not a target finding"
		}
	}`
	if err := os.WriteFile(path, []byte(raw), 0600); err != nil { t.Fatal(err) }
	r, err := BuildUnifiedReport([]string{path}, "")
	if err != nil { t.Fatal(err) }
	if len(r.Confirmed) != 0 || len(r.Potential) != 0 ||
		len(r.NativeR2LabReviews) != 1 || r.NativeR2LabReviews[0].Status != "lab_diagnostic_verified" {
		t.Fatalf("native lab evidence incorrectly became target findings: %+v", r)
	}
	html := filepath.Join(t.TempDir(), "out.html")
	if err := WriteHTML(html,r); err != nil { t.Fatal(err) }
	content,err:=os.ReadFile(html)
	if err !=nil {t.Fatal(err)}
	if !strings.Contains(string(content),"Independent native laboratory verification") ||
		!strings.Contains(string(content),"not automatically to the scanned HTTP target") {
		t.Fatal("native diagnostic section missing limitation")
	}
	if !strings.Contains(r.Markdown(),"independent of the scanned deployment") {
		t.Fatal("markdown does not show native diagnostic distinction")
	}
}

func TestExecutiveSummarySeparatesVersionOnlyPotential(t *testing.T) {
	r := UnifiedReport{Potential: []EvidenceEntry{{
		Category:"PHP runtime advisory CVE-2026-129481",
		Classification:"potential",
		Evidence:"upstream_affected_range / potential",
	}}}
	summary:=r.SubmissionSummary()
	if !strings.Contains(summary.ExecutiveSummary,"0 potential application findings, 1 version-only advisory reviews") {
		t.Fatalf("summary uses ambiguous potential count: %s",summary.ExecutiveSummary)
	}
}
