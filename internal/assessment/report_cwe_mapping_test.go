package assessment

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReportCWEForBoundedPHPFindings(t *testing.T) {
	cases := []struct {
		name, id, category, classification, endpoint, parameter, wantCWE, wantOWASP string
	}{
		{"phpinfo", "php.configuration_exposure", "Exposed PHP configuration page", "confirmed", "http://127.0.0.1:18138/phpinfo.php", "", "CWE-200", "A02:2025 Security Misconfiguration"},
		{"r1 file inclusion", "php.file_path_control", "Controlled local file inclusion canary observed", "confirmed", "http://127.0.0.1:18138/r1-fi-positive.php?page=default", "page", "CWE-98", "A05:2025 Injection"},
		{"r7 path traversal canary", "php.file_path_control", "Controlled local file inclusion canary observed", "confirmed", "http://127.0.0.1:18138/traversal-vulnerable.php?file=default", "file", "CWE-22", "A01:2025 Broken Access Control"},
		{"r7 dedicated proof", "php.path_traversal_bounded_document_root_escape", "Controlled path traversal", "confirmed", "http://127.0.0.1:18141/traversal-vulnerable.php", "file", "CWE-22", "A01:2025 Broken Access Control"},
		{"command", "php.command_injection", "Bounded command interpretation in owned loopback PHP fixture", "confirmed", "http://127.0.0.1:18138/command-vulnerable.php", "input", "CWE-78", "A05:2025 Injection"},
		{"deserialization", "php.unsafe_object_deserialization", "Controlled PHP object instantiation during deserialization", "confirmed", "http://127.0.0.1:18138/deser-vulnerable.php", "data", "CWE-502", "A08:2025 Software or Data Integrity Failures"},
		{"sqlite SQL lab", "php.sql_injection_bounded_sqlite_lab", "Controlled SQLite query manipulation verified in owned loopback PHP fixture", "confirmed", "http://127.0.0.1:18138/sql-vulnerable.php", "item", "CWE-89", "A05:2025 Injection"},
		{"source id absent SQL lab", "", "Controlled SQLite query manipulation verified in owned loopback PHP fixture", "confirmed", "http://127.0.0.1:18138/sql-vulnerable.php", "item", "CWE-89", "A05:2025 Injection"},
		{"technology header only", "php.technology_disclosure", "PHP technology disclosure", "potential", "http://127.0.0.1:18138/", "", "", "A02:2025 Security Misconfiguration"},
		{"potential phpinfo", "php.configuration_exposure", "Potentially exposed phpinfo page", "potential", "http://127.0.0.1:18138/phpinfo.php", "", "", "A02:2025 Security Misconfiguration"},
		{"unknown finding", "", "Random unknown issue", "potential", "http://127.0.0.1:18138/", "", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := EvidenceEntry{VulnerabilityID: tc.id, Category: tc.category, Classification: tc.classification, Endpoint: tc.endpoint, Parameter: tc.parameter}
			cwe, ow := taxonomy(e)
			if cwe != tc.wantCWE || ow != tc.wantOWASP {
				t.Fatalf("wrong taxonomy: CWE=%q OWASP=%q (want %q/%q)", cwe, ow, tc.wantCWE, tc.wantOWASP)
			}
		})
	}
}

func TestReportCWEVisibleInHTMLMarkdownWithoutChangingEvidence(t *testing.T) {
	r := UnifiedReport{
		Confirmed: []EvidenceEntry{
			{VulnerabilityID: "php.configuration_exposure", Category: "Exposed PHP configuration page", Classification: "confirmed", Severity: "medium", SourceFile: "scan.json"},
			{VulnerabilityID: "php.file_path_control", Category: "Controlled local file inclusion canary observed", Classification: "confirmed", Endpoint: "http://127.0.0.1:18138/traversal-vulnerable.php?file=default", Parameter: "file", SourceFile: "scan.json"},
			{VulnerabilityID: "php.sql_injection_bounded_sqlite_lab", Category: "Controlled SQLite query manipulation verified in owned loopback PHP fixture", Classification: "confirmed", Endpoint: "http://127.0.0.1:18138/sql-vulnerable.php", Parameter: "item", SourceFile: "scan.json"},
		},
		Potential: []EvidenceEntry{{VulnerabilityID: "php.technology_disclosure", Category: "PHP technology disclosure", Classification: "potential", SourceFile: "scan.json"}},
	}
	if len(r.Confirmed) != 3 || len(r.Potential) != 1 {
		t.Fatal("source evidence modified")
	}
	rows := r.Matrix()
	for i, want := range []string{"CWE-200", "CWE-22", "CWE-89", ""} {
		if rows[i].CWE != want {
			t.Fatalf("row %d: got %q, want %q", i, rows[i].CWE, want)
		}
		if want == "" && rows[i].MappingBasis == "indicative_taxonomy_not_additional_proof" && rows[i].OWASP == "" {
			t.Fatal("unmapped record promoted")
		}
	}
	p := filepath.Join(t.TempDir(), "cwe-report.html")
	if err := WriteHTML(p, r); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	h := string(b)
	for _, term := range []string{"<strong>CWE:</strong>", "CWE-200", "CWE-22", "CWE-89", "Not assigned"} {
		if !strings.Contains(h, term) {
			t.Fatalf("HTML CWE presentation missing %q", term)
		}
	}
	if strings.Count(h, `<article class="finding">`) != 4 {
		t.Fatal("finding count changed by CWE mapping")
	}
	md := r.Markdown()
	for _, term := range []string{"**CWE:** CWE-200", "**CWE:** CWE-22", "**CWE:** CWE-89", "**CWE:** Not assigned"} {
		if !strings.Contains(md, term) {
			t.Fatalf("Markdown CWE presentation missing %q", term)
		}
	}
	if len(r.Confirmed) != 3 || len(r.Potential) != 1 {
		t.Fatal("CWE rendering changed source evidence")
	}
}
