package assessment

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCVSSPrintSummaryPreservesFullProvenanceInHTMLAppendix(t *testing.T) {
	r := UnifiedReport{
		Confirmed: []EvidenceEntry{
			{
				Category: "Exposed PHP configuration page",
				Classification: "confirmed",
				Severity: "medium",
				Endpoint: "http://127.0.0.1:8080/phpinfo.php",
				VerifiedEffect: "PHP configuration information was retrieved using a bounded test",
				Evidence: "Anonymous GET returned HTTP 200 HTML with PHPinfo-specific markers",
				Remediation: "Remove public phpinfo pages",
				SourceFile: "lab-scan.json",
				CVSS: &CVSSRating{
					Version: "3.1", Score: 5.3,
					Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
					Source: "scanner:conditional-evidence-profile",
					RatingType: "conditional_scenario_not_verified_impact",
					ObservedEvidence: "Original exact HTTP 200 phpinfo confirmation",
					Assumptions: "PR:N (anonymous HTTP GET explicitly verified); C:L sensitive impact is a hypothetical assumption; no secret confirmed",
				},
			},
			{
				Category: "Controlled PHP object instantiation during deserialization",
				Classification: "confirmed",
				Severity: "medium",
				Endpoint: "http://127.0.0.1:8080/deser-vulnerable.php",
				Evidence: "Workflow matched: verified",
				SourceFile: "lab-scan.json",
				CVSS: &CVSSRating{
					Version: "3.1", Score: 5.3,
					Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
					Source: "scanner:conditional-evidence-profile",
					RatingType: "conditional_scenario_not_verified_impact",
					ObservedEvidence: "Inert __wakeup lab effect",
					Assumptions: "PR:N (no authentication configured for the successful scan request); I:L assumes unauthorized state change requiring a usable gadget",
				},
			},
		},
		Potential: []EvidenceEntry{
			{Category: "Reflected input", Classification: "potential", Severity: "info",
				Endpoint: "http://127.0.0.1:8080/dynamic-parameters.php", Evidence: "Escaped reflection only", SourceFile: "lab-scan.json",
				CVSSNotScoredReason: "Only escaped reflection was observed; no executable XSS."},
		},
	}
	path := filepath.Join(t.TempDir(), "report.html")
	if err := WriteHTML(path, r); err != nil {
		t.Fatal(err)
	}
	bytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	html := string(bytes)
	found := strings.Index(html, `<section id="findings">`)
	appendix := strings.Index(html, `<section class="appendix">`)
	if found < 0 || appendix <= found {
		t.Fatal("finding and interactive appendix sections missing")
	}
	main := html[found:appendix]
	audit := html[appendix:]
	for _, needle := range []string{"CVSS vector:", "Scoring basis:", "PR:N supported by anonymous HTTP GET", "C:L impact hypothetical", "I:L impact hypothetical",
		"Evidence / proof of observation", "Only escaped reflection was observed", "Risk:", "Remediation"} {
		if !strings.Contains(main, needle) {
			t.Errorf("concise finding missing %q", needle)
		}
	}
	for _, needle := range []string{"Full CVSS scoring provenance (findings)", "Assumed metrics:", "Observed basis:",
		"Original exact HTTP 200 phpinfo confirmation", "Inert __wakeup lab effect",
		"scanner:conditional-evidence-profile", "no secret confirmed", "usable gadget",
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"} {
		if !strings.Contains(audit, needle) {
			t.Errorf("full HTML appendix missing %q", needle)
		}
	}
	if strings.Contains(main, "Original exact HTTP 200 phpinfo confirmation") ||
		strings.Contains(main, "no secret confirmed") ||
		strings.Contains(main, "Inert __wakeup lab effect") ||
		strings.Contains(main, "CVSS scoring evidence") {
		t.Fatal("long full CVSS prose leaked back into the printable finding body")
	}
	if !strings.Contains(html, ".appendix{display:none!important}") ||
		!strings.Contains(html, "#conclusion,#limitations{margin-top:4pt;break-inside:avoid;page-break-inside:avoid}") {
		t.Fatal("print layout must hide audit appendix and keep short closing sections intact")
	}
	if len(r.Confirmed) != 2 || len(r.Potential) != 1 {
		t.Fatal("rendering must not change source finding counts")
	}
}

func TestConciseCVSSBasisRespectsScoringProvenance(t *testing.T) {
	cases := []struct {
		rating CVSSRating
		want string
	}{
		{CVSSRating{RatingType: "conditional_scenario_not_verified_impact",Vector:"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",Assumptions:"PR:N (anonymous HTTP GET explicitly verified)"}, "PR:N supported by anonymous HTTP GET; C:L impact hypothetical"},
		{CVSSRating{RatingType:"conditional_scenario_not_verified_impact", Vector:"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",Assumptions:"PR:N (no authentication configured for the successful scan request)"}, "PR:N observed without configured scan authentication; I:L impact hypothetical"},
		{CVSSRating{RatingType:"conditional_scenario_not_verified_impact", Vector:"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N",Assumptions:"PR:L (owned session required)"}, "PR:L required by the owned lab session; C:L impact hypothetical"},
		{CVSSRating{RatingType:"source_vector_calculated",Vector:"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",Source:"operator:explicit-vector"}, "Source-attributed score"},
	}
	for _, c := range cases {
		if actual := conciseCVSSBasis(&c.rating); !strings.Contains(actual, c.want) {
			t.Errorf("expected %q within %q", c.want, actual)
		}
	}
	if conciseCVSSBasis(nil) != "" {
		t.Fatal("nil score should not produce scoring explanation")
	}
}
