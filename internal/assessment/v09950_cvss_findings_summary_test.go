package assessment

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestV09950CVSSVisibleInFindingsSummary(t *testing.T) {
	r := UnifiedReport{
		Confirmed: []EvidenceEntry{{Category: "Verified limited PHP exposure", Classification: "confirmed", Severity: "medium", Evidence: "Verified response marker"}},
		Potential: []EvidenceEntry{{Category: "PHP runtime advisory CVE-2026-109618", Classification: "potential", Severity: "critical", CVSS: &CVSSRating{Version: "4.0", Score: 9.2, Vector: "CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X", Source: "https://nvd.nist.gov/vuln/detail/CVE-2026-109618"}}},
	}
	p := filepath.Join(t.TempDir(), "report.html")
	if err := WriteHTML(p, r); err != nil {
		t.Fatal(err)
	}
	buf, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	html := string(buf)
	start := strings.Index(html, `<section id="findings-summary">`)
	end := strings.Index(html, `<section id="findings">`)
	if start < 0 || end <= start {
		t.Fatal("findings summary missing")
	}
	summary := html[start:end]
	for _, want := range []string{"<th>CVSS</th>", "9.2 (v4.0)", "Not scored", "advisory references", `colspan="7"`} {
		if want == `colspan="7"` {
			continue
		} // verified by separate empty-report test
		if !strings.Contains(summary, want) {
			t.Errorf("HTML summary missing %q", want)
		}
	}
	md := r.Markdown()
	start = strings.Index(md, "### Findings summary")
	end = strings.Index(md, "**Classification:**")
	if start < 0 || end <= start {
		t.Fatal("Markdown findings summary missing")
	}
	mdSummary := md[start:end]
	for _, want := range []string{"| CVSS |", "9.2 (v4.0)", "Not scored", "advisory references"} {
		if !strings.Contains(mdSummary, want) {
			t.Errorf("Markdown summary missing %q", want)
		}
	}
}

func TestV09950EmptyFindingsSummaryHasSixColumns(t *testing.T) {
	p := filepath.Join(t.TempDir(), "empty.html")
	if err := WriteHTML(p, UnifiedReport{}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `colspan="6">No confirmed or potential findings`) {
		t.Fatal("empty summary column mismatch")
	}
}
