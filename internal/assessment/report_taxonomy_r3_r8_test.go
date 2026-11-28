package assessment

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRecentFindingTaxonomyMapping(t *testing.T) {
	cases := []struct { id, name, status, cwe, owasp string } {
		{"php.executable_upload", "Controlled PHP upload execution verified", "confirmed", "CWE-434", "A06:2025 Insecure Design"},
		{"php.broken_object_authorization", "Controlled cross-account authorization violation in owned PHP fixture", "confirmed", "CWE-639", "A01:2025 Broken Access Control"},
		{"php.reflected_xss_browser_bounded", "Browser-executed reflected XSS in authorized DVWA lab", "confirmed", "CWE-79", "A05:2025 Injection"},
		{"php.reflected_xss_browser_bounded", "Browser-executed reflected XSS in authorized DVWA lab", "potential", "", ""},
		{"", "Browser-executed reflected XSS in authorized DVWA lab", "confirmed", "CWE-79", "A05:2025 Injection"},
		{"php.upload_extension_validation", "Unrestricted file-extension acceptance in authorized Mutillidae level-0 lab", "confirmed", "CWE-183", "A06:2025 Insecure Design"},
		{"php.upload_extension_validation", "Unrestricted file-extension acceptance in authorized Mutillidae level-0 lab", "potential", "", ""},
		{"php.upload_extension_validation", "Unknown extension issue", "confirmed", "", ""},
		{"", "Controlled PHP upload execution verified", "confirmed", "CWE-434", "A06:2025 Insecure Design"},
		{"", "Controlled cross-account authorization violation in owned PHP fixture", "confirmed", "CWE-639", "A01:2025 Broken Access Control"},
		{"php.public_upload_retrieval", "Controlled inert upload publicly retrievable", "observed", "", ""},
		{"", "Unknown novel issue", "potential", "", ""},
	}
	for _, tc := range cases {
		gotCWE, gotOWASP := taxonomy(EvidenceEntry{VulnerabilityID: tc.id, Category: tc.name, Classification: tc.status})
		if gotCWE != tc.cwe || gotOWASP != tc.owasp {
			t.Errorf("%s/%s: got %q %q; want %q %q", tc.id, tc.name, gotCWE, gotOWASP, tc.cwe, tc.owasp)
		}
	}
	if cweName("CWE-434") != "Unrestricted Upload of File with Dangerous Type" || cweName("CWE-183") != "Permissive List of Allowed Inputs" {
		t.Fatal("new weakness names unavailable")
	}
}

func TestRecentFindingTaxonomyInUnifiedJSONMarkdownHTML(t *testing.T) {
	dir := t.TempDir()
	in := map[string]any{
		"target":"http://127.0.0.1:8080/", "status":"completed",
		"findings":[]map[string]any{
			{"vulnerability_id":"php.executable_upload", "name":"Controlled PHP upload execution verified", "status":"confirmed", "severity":"medium", "url":"http://127.0.0.1:8080/upload-vulnerable/upload.php", "evidence":"fixed harmless PHP marker executed", "verified_effect":"Fixed harmless uploaded script executed", "exploitability_status":"bounded_effect_verified"},
			{"vulnerability_id":"php.broken_object_authorization", "name":"Controlled cross-account authorization violation in owned PHP fixture", "status":"confirmed", "severity":"medium", "url":"http://127.0.0.1:8080/r8-authorization-vulnerable.php", "evidence":"Alice retrieved Bob's dummy document while patched control denied", "verified_effect":"Synthetic cross-owner access", "exploitability_status":"bounded_effect_verified"},
		},
		"observations":[]map[string]any{
			{"name":"Controlled inert upload publicly retrievable", "status":"observed", "url":"http://127.0.0.1:8080/upload-vulnerable/upload.php", "evidence":"inert text retrieval only"},
		},
	}
	b, err := json.Marshal(in)
	if err != nil { t.Fatal(err) }
	p := filepath.Join(dir, "scan.json")
	if err := os.WriteFile(p, b, 0600); err != nil { t.Fatal(err) }
	r, err := BuildUnifiedReport([]string{p}, "")
	if err != nil { t.Fatal(err) }
	if len(r.Confirmed) != 2 { t.Fatalf("changed confirmed count: %d", len(r.Confirmed)) }
	cwes := []string{"CWE-434", "CWE-639"}
	owasps := []string{"A06:2025 Insecure Design", "A01:2025 Broken Access Control"}
	for i := range r.Confirmed {
		if r.Confirmed[i].CWE != cwes[i] || r.Confirmed[i].OWASP != owasps[i] ||
			r.Confirmed[i].MappingBasis != "indicative_taxonomy_not_additional_proof" ||
			r.AssessmentMatrix[i].CWE != cwes[i] || r.AssessmentMatrix[i].OWASP != owasps[i] {
			t.Fatalf("finding %d not mapped consistently: %+v", i, r.Confirmed[i])
		}
	}
	for _, o := range r.Observations {
		if o.Category == "Controlled inert upload publicly retrievable" && (o.CWE != "" || o.OWASP != "") {
			t.Fatal("inert file retrieval incorrectly mapped to executable upload")
		}
	}
	encoded, err := json.Marshal(r)
	if err != nil { t.Fatal(err) }
	for _, want := range []string{`"cwe":"CWE-434"`, `"cwe":"CWE-639"`, `"owasp":"A06:2025 Insecure Design"`, `"owasp":"A01:2025 Broken Access Control"`} {
		if !strings.Contains(string(encoded), want) { t.Fatalf("summary JSON missing %s", want) }
	}
	markdown := r.Markdown()
	for _, want := range []string{
		"**CWE:** CWE-434: Unrestricted Upload of File with Dangerous Type",
		"**CWE:** CWE-639: Authorization Bypass Through User-Controlled Key",
		"**OWASP Top 10:2025:** A06:2025 Insecure Design",
		"**OWASP Top 10:2025:** A01:2025 Broken Access Control",
	} {
		if !strings.Contains(markdown,want) { t.Fatalf("Markdown missing %q",want) }
	}
	htmlPath := filepath.Join(dir,"report.html")
	if err := WriteHTML(htmlPath,r); err != nil { t.Fatal(err) }
	h, err := os.ReadFile(htmlPath)
	if err != nil { t.Fatal(err) }
	for _, want := range []string{
		"<strong>CWE:</strong> CWE-434: Unrestricted Upload of File with Dangerous Type",
		"<strong>CWE:</strong> CWE-639: Authorization Bypass Through User-Controlled Key",
		"<strong>OWASP:</strong> A06:2025 Insecure Design",
		"<strong>OWASP:</strong> A01:2025 Broken Access Control",
	} {
		if !strings.Contains(string(h),want) { t.Fatalf("HTML missing %q",want) }
	}
	if strings.Count(string(h), `<article class="finding">`) != 2 { t.Fatal("rendering changed findings count") }
	for _, unwanted := range []string{"Reporting date", "scan.json", "<th>Evidence source</th>"} {
		if strings.Contains(string(h), unwanted) { t.Fatalf("HTML exposes unwanted presentation detail %q", unwanted) }
	}
}

func TestUnverifiedReflectionLeavesTaxonomyUnassigned(t *testing.T) {
	dir := t.TempDir()
	payload := map[string]any{
		"target": "http://127.0.0.1:8080/", "status": "completed",
		"findings": []map[string]any{
			{"vulnerability_id": "php.technology_disclosure", "name": "PHP technology disclosure", "status": "potential", "severity": "info", "url": "http://127.0.0.1:8080/", "evidence": "X-Powered-By contains PHP"},
			{"name": "Reflected input (XSS requires further verification)", "status": "potential", "severity": "info", "url": "http://127.0.0.1:8080/dynamic-parameters.php", "parameter": "search", "evidence": "HTML metacharacters appear escaped; XSS execution not established"},
		},
	}
	raw, err := json.Marshal(payload)
	if err != nil { t.Fatal(err) }
	in := filepath.Join(dir, "scan.json")
	if err := os.WriteFile(in, raw, 0600); err != nil { t.Fatal(err) }
	r, err := BuildUnifiedReport([]string{in}, "")
	if err != nil { t.Fatal(err) }
	matrix := r.Matrix()
	if len(matrix) != 2 { t.Fatalf("unexpected matrix count %d", len(matrix)) }
	if matrix[0].CWE != "" || matrix[0].OWASP != "A02:2025 Security Misconfiguration" || matrix[0].TaxonomyNotAssignedReason == "" {
		t.Fatalf("technology disclosure mapping unsound: %+v", matrix[0])
	}
	if matrix[1].CWE != "" || matrix[1].OWASP != "" || matrix[1].TaxonomyNotAssignedReason == "" {
		t.Fatalf("escaped reflection must not be called XSS: %+v", matrix[1])
	}
	out := filepath.Join(dir, "report.html")
	if err := WriteHTML(out, r); err != nil { t.Fatal(err) }
	h, err := os.ReadFile(out)
	if err != nil { t.Fatal(err) }
	if strings.Count(string(h), "<strong>Taxonomy limitation:</strong>") != 2 {
		t.Fatal("HTML does not explain both deliberately absent mappings")
	}
	if strings.Contains(string(h), "<strong>CWE:</strong> CWE-79") {
		t.Fatal("HTML fabricated a confirmed XSS weakness from escaped reflection")
	}
}

func TestChromiumDVWAConfirmedXSSInUnifiedReport(t *testing.T) {
	dir := t.TempDir()
	scan := map[string]any{
		"target": "http://192.168.28.130/dvwa/", "status": "completed",
		"findings": []map[string]any{{
			"vulnerability_id": "php.reflected_xss_browser_bounded",
			"rule_id": "dvwa-automatic-browser-xss",
			"name": "Browser-executed reflected XSS in authorized DVWA lab",
			"status": "confirmed", "severity": "medium",
			"url": "http://192.168.28.130/dvwa/vulnerabilities/xss_r/",
			"parameter": "name",
			"evidence": "Two independent bounded DOM mutation markers executed in Chromium",
			"verified_effect": "Fixed JavaScript mutated the DOM in the authorized DVWA lab",
			"exploitability_status": "bounded_effect_verified",
		}},
	}
	raw, err := json.Marshal(scan)
	if err != nil { t.Fatal(err) }
	in := filepath.Join(dir, "scan.json")
	if err := os.WriteFile(in, raw, 0600); err != nil { t.Fatal(err) }
	r, err := BuildUnifiedReport([]string{in}, "")
	if err != nil { t.Fatal(err) }
	if len(r.Confirmed) != 1 || r.Confirmed[0].CWE != "CWE-79" ||
		r.Confirmed[0].OWASP != "A05:2025 Injection" {
		t.Fatalf("browser-confirmed DVWA XSS taxonomy missing: %+v", r.Confirmed)
	}
	if len(r.AssessmentMatrix) != 1 || r.AssessmentMatrix[0].CWE != "CWE-79" {
		t.Fatal("assessment matrix lost verified XSS mapping")
	}
	out := filepath.Join(dir, "report.html")
	if err := WriteHTML(out, r); err != nil { t.Fatal(err) }
	data, err := os.ReadFile(out)
	if err != nil { t.Fatal(err) }
	for _, expected := range []string{
		"<strong>CWE:</strong> CWE-79:",
		"<strong>OWASP:</strong> A05:2025 Injection",
	} {
		if !strings.Contains(string(data), expected) {
			t.Fatalf("HTML missing Chromium XSS taxonomy %q", expected)
		}
	}
}
