package scanner

import (
	"strings"
	"testing"

	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
)

func TestMutillidaeR3ExtensionFindingExactProof(t *testing.T) {
	d := contract.MutillidaeUploadDiagnostic{Requests: 3, SecurityLevel: "0", Positive: "accepted_observed", Negative: "accepted_observed"}
	a := ParameterAssessment{Workflow: "r3-mutillidae-upload-bounded", Outcome: "unrestricted_extension_acceptance_observed", Method: "POST", URL: "http://192.168.28.130/mutillidae/index.php?page=upload-file.php", Parameter: "filename"}
	f, ok := mutillidaeR3ExtensionFinding(d, a)
	if !ok || f.Status != "confirmed" || f.Severity != "low" || f.VerifiedEffect == "" || f.CVSS != nil || f.CVSSNotScoredReason == "" || f.ExploitabilityStatus != "bounded_effect_verified" {
		t.Fatalf("expected bounded extension-policy finding: %+v, ok=%v", f, ok)
	}
	if strings.Contains(strings.ToLower(f.Evidence), "php executed") || strings.Contains(strings.ToLower(f.Evidence), "arbitrary code") {
		t.Fatal("overstated exploitability")
	}
}

func TestMutillidaeR3ExtensionFindingFailClosed(t *testing.T) {
	base := contract.MutillidaeUploadDiagnostic{Requests: 3, SecurityLevel: "0", Positive: "accepted_observed", Negative: "accepted_observed"}
	a := ParameterAssessment{Workflow: "r3-mutillidae-upload-bounded", Outcome: "unrestricted_extension_acceptance_observed", Method: "POST", URL: "http://127.0.0.1/mutillidae/index.php?page=upload-file.php", Parameter: "filename"}
	checks := []struct {
		name string
		edit func(*contract.MutillidaeUploadDiagnostic, *ParameterAssessment)
	}{
		{"wrong level", func(d *contract.MutillidaeUploadDiagnostic, _ *ParameterAssessment) { d.SecurityLevel = "5" }},
		{"short proof", func(d *contract.MutillidaeUploadDiagnostic, _ *ParameterAssessment) { d.Requests = 2 }},
		{"denied extension", func(d *contract.MutillidaeUploadDiagnostic, _ *ParameterAssessment) { d.Negative = "rejected_observed" }},
		{"unknown positive", func(d *contract.MutillidaeUploadDiagnostic, _ *ParameterAssessment) { d.Positive = "unknown" }},
		{"not assessed", func(_ *contract.MutillidaeUploadDiagnostic, a *ParameterAssessment) { a.Outcome = "not_assessed" }},
		{"wrong workflow", func(_ *contract.MutillidaeUploadDiagnostic, a *ParameterAssessment) { a.Workflow = "other" }},
		{"public IP", func(_ *contract.MutillidaeUploadDiagnostic, a *ParameterAssessment) { a.URL = "http://8.8.8.8/mutillidae/index.php?page=upload-file.php" }},
		{"wrong path", func(_ *contract.MutillidaeUploadDiagnostic, a *ParameterAssessment) { a.URL = "http://127.0.0.1/upload.php" }},
		{"wrong query", func(_ *contract.MutillidaeUploadDiagnostic, a *ParameterAssessment) { a.URL = "http://127.0.0.1/mutillidae/index.php?page=other.php" }},
		{"username in URL", func(_ *contract.MutillidaeUploadDiagnostic, a *ParameterAssessment) { a.URL = "http://user@127.0.0.1/mutillidae/index.php?page=upload-file.php" }},
		{"bad parameter", func(_ *contract.MutillidaeUploadDiagnostic, a *ParameterAssessment) { a.Parameter = "other" }},
	}
	for _, check := range checks {
		t.Run(check.name, func(t *testing.T) {
			d := base
			p := a
			check.edit(&d, &p)
			if finding, ok := mutillidaeR3ExtensionFinding(d, p); ok {
				t.Fatalf("unexpected finding: %+v", finding)
			}
		})
	}
}
