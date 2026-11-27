package assessment

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestV09950CVSS31ReferenceAndFailClosed(t *testing.T) {
	cases := []struct {
		vector string
		want   float64
		ok     bool
	}{
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, true},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10, true},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0, true},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H", 0, false},
		{"CVSS:3.1/AV:N/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 0, false},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/XX:X", 0, false},
	}
	for _, c := range cases {
		got, ok := scoreCVSS31(c.vector)
		if ok != c.ok || (ok && got != c.want) {
			t.Errorf("vector=%s got=%.1f/%v want=%.1f/%v", c.vector, got, ok, c.want, c.ok)
		}
	}
	if validatedCVSS(&CVSSRating{Version: "3.1", Vector: cases[0].vector, Source: ""}, false) != nil {
		t.Fatal("unattributed score allowed")
	}
	cv := validatedCVSS(&CVSSRating{Version: "3.1", Vector: cases[0].vector, Score: 1.2, Source: "local:approved-vector"}, false)
	if cv == nil || cv.Score != 9.8 || cv.RatingType != "source_vector_calculated" {
		t.Fatalf("bad vector validation: %+v", cv)
	}
	if validatedCVSS(&CVSSRating{Version: "4.0", Vector: "CVSS:4.0/AV:N", Score: 10, Source: "local"}, false) != nil {
		t.Fatal("v4 local calculation must not be claimed")
	}
}
func TestV09950CVSSAndEffectFlowToReports(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "scan.json")
	raw := `{"target":"http://127.0.0.1:8080/","status":"completed","findings":[{"name":"Bounded command interpretation","vulnerability_id":"php.controlled_command_injection","status":"confirmed","severity":"medium","evidence":"Workflow matched: verified","url":"http://127.0.0.1:8080/cmd","cvss":{"version":"3.1","vector":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H","score":0,"source":"operator:explicit-vector"}},{"name":"Reflection needs XSS verification","status":"potential","severity":"info","url":"http://127.0.0.1:8080/xss"}],"advisory_assessments":[{"id":"CVE-TEST-1","category":"php_runtime_memory_state","severity":"critical","exposure_status":"potential","version_status":"upstream_affected_range","cvss":{"version":"3.1","vector":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H","score":9.8,"source":"https://example.org/advisory"}}]}`
	if err := os.WriteFile(input, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	r, err := BuildUnifiedReport([]string{input}, "")
	if err != nil {
		t.Fatal(err)
	}
	m := r.Matrix()
	if m[0].CVSS == nil || m[0].CVSS.Score != 9.8 || m[0].VerifiedEffect == "" {
		t.Fatalf("confirmed source effect/cvss lost: %+v", m[0])
	}
	if m[2].CVSS != nil || m[2].ExploitabilityStatus != "not_established" {
		t.Fatalf("unsupported scoring inferred: %+v", m[2])
	}
	if m[1].CVSS == nil || !strings.HasPrefix(m[1].CVSS.RatingType, "advisory_reference_") || m[1].ExploitabilityStatus != "not_established" {
		t.Fatalf("advisory score promoted: %+v", m[1])
	}
	html := filepath.Join(dir, "report.html")
	if err := WriteHTML(html, r); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(html)
	if err != nil {
		t.Fatal(err)
	}
	for _, term := range []string{"CVSS:", "9.8 (v3.1)", "Verified bounded effect", "Not scored", "advisory scores are references"} {
		if !strings.Contains(string(b), term) {
			t.Errorf("HTML missing %q", term)
		}
	}
	md := r.Markdown()
	for _, term := range []string{"**CVSS:**", "9.8", "**Verified bounded effect:**", "Not scored"} {
		if !strings.Contains(md, term) {
			t.Errorf("Markdown missing %q", term)
		}
	}
}

func TestV09950BoundedDVWAEffectDoesNotClaimBroaderExploitation(t *testing.T) {
	r := UnifiedReport{Confirmed: []EvidenceEntry{{Category: "Bounded command interpretation in explicitly authorized DVWA Low lab", Endpoint: "http://192.168.28.130/dvwa/vulnerabilities/exec/", Classification: "confirmed", Severity: "medium", Evidence: "Workflow matched: verified", Exploitability: "not_established"}}}
	m := r.Matrix()
	if len(m) != 1 || !strings.Contains(m[0].VerifiedEffect, "bounded shell separator") || m[0].ExploitabilityStatus != "not_established" {
		t.Fatalf("bounded effect conflated with exploitation: %+v", m)
	}
	r.Confirmed[0].Evidence = "Workflow matched: unverified"
	if r.Matrix()[0].VerifiedEffect != "" {
		t.Fatal("unverified control promoted to effect")
	}
}
func TestV09950PublishedV4MetadataRequiresCompleteBaseVector(t *testing.T) {
	valid := "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"
	if !validCVSS40Vector(valid) {
		t.Fatal("valid v4 base vector rejected")
	}
	rating := validatedCVSS(&CVSSRating{Version: "4.0", Vector: valid, Score: 9.3, Source: "https://nvd.nist.gov/vuln/detail/CVE-2026-12345"}, true)
	if rating == nil || rating.RatingType != "advisory_reference_published_advisory_reference" {
		t.Fatalf("published v4 reference lost: %+v", rating)
	}
	if validatedCVSS(&CVSSRating{Version: "4.0", Vector: "CVSS:4.0/AV:N/AC:L", Score: 9.3, Source: "https://nvd.nist.gov/vuln/detail/CVE-2026-12345"}, true) != nil {
		t.Fatal("partial v4 vector accepted")
	}
}

func TestV09950PublishedV4FullVectorFlowsToReport(t *testing.T) {
	vector := "CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X"
	if !validCVSS40Vector(vector) {
		t.Fatal("published vector with optional metrics rejected")
	}
	rating := validatedCVSS(&CVSSRating{Version: "4.0", Vector: vector, Score: 9.2, Source: "https://nvd.nist.gov/vuln/detail/CVE-2026-109618"}, true)
	if rating == nil || rating.Score != 9.2 {
		t.Fatalf("v4 score lost: %+v", rating)
	}
	dir := t.TempDir()
	input := filepath.Join(dir, "scan.json")
	raw := `{"target":"http://127.0.0.1/dvwa/","status":"completed","advisory_assessments":[{"id":"CVE-2026-109618","category":"php_runtime_memory_state","version_status":"upstream_affected_range","exposure_status":"potential","severity":"critical","cvss":{"version":"4.0","score":9.2,"vector":"` + vector + `","source":"https://nvd.nist.gov/vuln/detail/CVE-2026-109618"}}]}`
	if err := os.WriteFile(input, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	report, err := BuildUnifiedReport([]string{input}, "")
	if err != nil {
		t.Fatal(err)
	}
	matrix := report.Matrix()
	if len(matrix) < 1 || matrix[0].CVSS == nil || matrix[0].CVSS.Score != 9.2 || matrix[0].ExploitabilityStatus != "not_established" {
		t.Fatalf("CVSS/reference or exploitability mismatch: %+v", matrix)
	}
	html := filepath.Join(dir, "report.html")
	if err := WriteHTML(html, report); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(html)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "9.2 (v4.0)") || !strings.Contains(string(b), "advisory scores are references") {
		t.Fatal("published v4 CVSS missing from HTML")
	}
	if !strings.Contains(report.Markdown(), "9.2") {
		t.Fatal("published v4 CVSS missing from markdown")
	}
	for _, bad := range []string{vector + "/AV:L", strings.Replace(vector, "/E:X", "/E:INVALID", 1), strings.Replace(vector, "/CR:X", "/ZZ:X", 1)} {
		if validCVSS40Vector(bad) {
			t.Fatalf("invalid v4 vector accepted: %s", bad)
		}
	}
}
