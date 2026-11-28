package assessment

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestR3AssessmentVisibleWithoutVulnerabilityPromotion(t *testing.T) {
	dir := t.TempDir()
	sourcePath := filepath.Join(dir, "mutillidae-scan.json")
	input := `{
		"target":"http://192.0.2.15/mutillidae/",
		"status":"completed",
		"auth_status":"authenticated_verified_with_credentials",
		"mutillidae_security":{"original_level":"0","verified_level":"5","status":"verified"},
		"parameter_assessments":[
			{"workflow":"r3-application-upload","method":"POST","url":"http://192.0.2.15/mutillidae/index.php?page=upload-file.php","parameter":"filename","outcome":"upload_acceptance_observed","reason":"acceptance marker observed; storage and execution not proven"},
			{"workflow":"r3-mutillidae-upload-bounded","method":"POST","url":"http://192.0.2.15/mutillidae/index.php?page=upload-file.php","parameter":"filename","outcome":"policy_controls_observed","reason":"PNG accepted; invalid extension rejected"}
		],
		"workflow_outcomes":[
			{"id":"r3-application-upload","outcome":"observed"},
			{"id":"r3-mutillidae-upload-bounded","outcome":"observed"},
			{"id":"r3-unavailable-fixture","outcome":"not_assessed","reason":"no eligible form"}
		]
	}`
	if err := os.WriteFile(sourcePath, []byte(input), 0600); err != nil {
		t.Fatal(err)
	}
	r, err := BuildUnifiedReport([]string{sourcePath}, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Confirmed) != 0 || len(r.R3Assessments) != 3 {
		t.Fatalf("R3 outcomes must not become findings: confirmed=%d r3=%+v", len(r.Confirmed), r.R3Assessments)
	}
	if r.R3Assessments[0].SecurityLevel != "5" || r.R3Assessments[0].Authentication != "authenticated_verified_with_credentials" {
		t.Fatalf("verified context lost: %+v", r.R3Assessments[0])
	}
	htmlPath := filepath.Join(dir, "report.html")
	if err := WriteHTML(htmlPath, r); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(htmlPath)
	if err != nil {
		t.Fatal(err)
	}
	html := string(data)
	for _, want := range []string{
		`id="r3-upload-assessment"`, "upload_acceptance_observed", "policy_controls_observed",
		"no eligible form", "Security level: 5", "@media screen{", "overflow-wrap:anywhere",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("HTML missing %q", want)
		}
	}
	if strings.Contains(html, "R3 confirmed vulnerability") {
		t.Fatal("R3 observation incorrectly upgraded")
	}
	md := r.Markdown()
	for _, want := range []string{"## File upload assessment (R3)", "upload_acceptance_observed", "policy_controls_observed"} {
		if !strings.Contains(md, want) {
			t.Errorf("Markdown missing %q", want)
		}
	}
}

func TestR3PresentationEscapesUntrustedReasons(t *testing.T) {
	r := UnifiedReport{R3Assessments: []R3AssessmentRow{{Workflow: "r3-application-upload", Outcome: "inconclusive", Reason: `<script>alert(1)</script>`}}}
	path := filepath.Join(t.TempDir(), "safe.html")
	if err := WriteHTML(path, r); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), `<script>alert(1)</script>`) || !strings.Contains(string(b), `&lt;script&gt;`) {
		t.Fatal("R3 source reason was not HTML-escaped")
	}
}
