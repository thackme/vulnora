package scanner

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestRawScanFindingTaxonomyEvidenceBoundaries(t *testing.T) {
	type want struct {
		cwe, owasp string
	}
	cases := []struct {
		id, name, status, path, parameter, evidence string
		want                                     want
	}{
		{"php.configuration_exposure", "Exposed PHP configuration page", "confirmed", "/phpinfo.php", "", "HTTP 200 PHP Version phpinfo", want{"CWE-200", "A02:2025 Security Misconfiguration"}},
		{"php.file_path_control", "Controlled local file inclusion canary observed", "confirmed", "/r1-fi-positive.php", "page", "Controlled canary matched", want{"CWE-98", "A05:2025 Injection"}},
		{"php.file_path_control", "Controlled local file inclusion canary observed", "confirmed", "/traversal-vulnerable.php", "file", "Controlled canary matched", want{"CWE-22", "A01:2025 Broken Access Control"}},
		{"php.controlled_command_injection", "Bounded command interpretation in owned loopback PHP fixture", "confirmed", "/command-vulnerable.php", "input", "bounded effect", want{"CWE-78", "A05:2025 Injection"}},
		{"php.unsafe_object_deserialization", "Controlled PHP object instantiation during deserialization", "confirmed", "/deser-vulnerable.php", "data", "fixed __wakeup", want{"CWE-502", "A08:2025 Software or Data Integrity Failures"}},
		{"php.executable_upload", "Controlled PHP upload execution verified", "confirmed", "/upload-vulnerable/upload.php", "", "fixed script executed", want{"CWE-434", "A06:2025 Insecure Design"}},
		{"php.broken_object_authorization", "Controlled cross-account authorization violation in owned PHP fixture", "confirmed", "/r8-authorization-vulnerable.php", "", "cross-owner test", want{"CWE-639", "A01:2025 Broken Access Control"}},
		{"php.technology_disclosure", "PHP technology disclosure", "potential", "/", "", "X-Powered-By: PHP", want{"", "A02:2025 Security Misconfiguration"}},
		{"", "Reflected input (XSS requires further verification)", "potential", "/dynamic-parameters.php", "search", "HTML metacharacters appear escaped; XSS execution not established", want{"", ""}},
	}
	r := Report{Target: "http://127.0.0.1:8080/", Status: "completed"}
	for _, tc := range cases {
		r.Findings = append(r.Findings, Finding{
			VulnerabilityID: tc.id, Name: tc.name, Status: tc.status,
			URL: "http://127.0.0.1:8080" + tc.path, Parameter: tc.parameter, Evidence: tc.evidence,
		})
	}
	annotateScanFindingTaxonomy(&r)
	if len(r.Findings) != len(cases) {
		t.Fatalf("mapping changed finding count: %d", len(r.Findings))
	}
	for i, f := range r.Findings {
		tc := cases[i]
		if f.CWE != tc.want.cwe || f.OWASP != tc.want.owasp {
			t.Errorf("%s: CWE=%q OWASP=%q; expected CWE=%q OWASP=%q", tc.name, f.CWE, f.OWASP, tc.want.cwe, tc.want.owasp)
		}
		if f.Status != tc.status || f.Evidence != tc.evidence {
			t.Errorf("%s: taxonomy changed source status or evidence", tc.name)
		}
		if tc.want.cwe == "" || tc.want.owasp == "" {
			if f.TaxonomyNotAssignedReason == "" {
				t.Errorf("%s: missing transparent nonmapping reason", tc.name)
			}
		} else if f.TaxonomyNotAssignedReason != "" || f.CWEName == "" || f.MappingBasis == "" {
			t.Errorf("%s: mapped taxonomy metadata incomplete", tc.name)
		}
	}
	encoded, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{
		`"cwe":"CWE-434"`, `"owasp":"A06:2025 Insecure Design"`,
		`"cwe":"CWE-639"`, `"owasp":"A01:2025 Broken Access Control"`,
		`"taxonomy_not_assigned_reason"`,
	} {
		if !strings.Contains(string(encoded), token) {
			t.Fatalf("raw scan JSON missing %s", token)
		}
	}
}
