package assessment

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCWENameMITRELookupAndUnknowns(t *testing.T) {
	tests := map[string]string{
		"CWE-200": "Exposure of Sensitive Information to an Unauthorized Actor",
		"CWE-98":  "Improper Control of Filename for Include/Require Statement in PHP Program ('PHP Remote File Inclusion')",
		"CWE-22":  "Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')",
		"CWE-78":  "Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')",
		"CWE-79":  "Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
		"CWE-89":  "Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')",
		"CWE-502": "Deserialization of Untrusted Data",
		"CWE-639": "Authorization Bypass Through User-Controlled Key",
	}
	for id, name := range tests {
		if got := cweName(id); got != name {
			t.Fatalf("%s: got %q, want %q", id, got, name)
		}
		if got := cweLabel(id); got != id+": "+name {
			t.Fatalf("%s: wrong display label %q", id, got)
		}
	}
	if got := cweLabel(""); got != "Not assigned" {
		t.Fatalf("unmapped CWE should stay unassigned, got %q", got)
	}
	if got := cweLabel("CWE-99999"); got != "CWE-99999" {
		t.Fatalf("unknown CWE name was invented: %q", got)
	}
}

func TestCWENameDisplayedInHTMLMarkdownAndJSONMatrix(t *testing.T) {
	r := UnifiedReport{Confirmed: []EvidenceEntry{
		{Category: "Exposed PHP configuration page", VulnerabilityID: "php.configuration_exposure", Classification: "confirmed", Severity: "medium", SourceFile: "scan.json"},
		{Category: "Controlled PHP object instantiation during deserialization", VulnerabilityID: "php.unsafe_object_deserialization", Classification: "confirmed", Severity: "medium", SourceFile: "scan.json"},
		{Category: "Controlled SQLite query manipulation verified in owned loopback PHP fixture", VulnerabilityID: "php.sql_injection_bounded_sqlite_lab", Classification: "confirmed", Severity: "medium", SourceFile: "scan.json"},
	}, Potential: []EvidenceEntry{
		{Category: "PHP technology disclosure", VulnerabilityID: "php.technology_disclosure", Classification: "potential", Severity: "info", SourceFile: "scan.json"},
	}}
	rows := r.Matrix()
	if len(rows) != 4 || rows[0].CWE != "CWE-200" || rows[0].CWEName != cweName("CWE-200") || rows[1].CWEName != "Deserialization of Untrusted Data" || rows[2].CWEName != cweName("CWE-89") || rows[3].CWE != "" || rows[3].CWEName != "" {
		t.Fatalf("CWE metadata is missing or fabricated: %+v", rows)
	}
	file := filepath.Join(t.TempDir(), "report.html")
	if err := WriteHTML(file, r); err != nil {
		t.Fatal(err)
	}
	buf, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	html := string(buf)
	for _, term := range []string{
		"CWE-200: Exposure of Sensitive Information to an Unauthorized Actor",
		"CWE-502: Deserialization of Untrusted Data",
		"CWE-89: Improper Neutralization of Special Elements used in an SQL Command",
		"A08:2025 Software or Data Integrity Failures", "Not assigned",
	} {
		if !strings.Contains(html, term) {
			t.Fatalf("HTML missing %q", term)
		}
	}
	markdown := r.Markdown()
	for _, term := range []string{
		"CWE-200: Exposure of Sensitive Information to an Unauthorized Actor",
		"CWE-502: Deserialization of Untrusted Data",
		"CWE-89: Improper Neutralization of Special Elements used in an SQL Command",
		"**CWE:** Not assigned",
	} {
		if !strings.Contains(markdown, term) {
			t.Fatalf("Markdown missing %q", term)
		}
	}
	if len(r.Confirmed) != 3 || len(r.Potential) != 1 {
		t.Fatal("source evidence was modified")
	}
}
