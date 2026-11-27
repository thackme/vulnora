package assessment

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestV097MatrixAndEscapedHTML(t *testing.T) {
	r := UnifiedReport{
		Confirmed: []EvidenceEntry{{VulnerabilityID:"php.controlled_command_injection", Category:"Controlled command", Severity:"medium", Evidence:"<script>alert(1)</script>", SourceFile:"test.json", Exploitability:"bounded proof"}},
		NegativeControls: []EvidenceEntry{{Category:"Controlled command injection", Classification:"not_observed"}},
		Potential: []EvidenceEntry{{Category:"unknown category", Classification:"potential"}},
	}
	m := r.Matrix()
	if len(m)!=3 || m[0].CWE!="CWE-78" || m[0].Severity!="medium" || m[1].MappingBasis!="unmapped" || m[2].Confidence!="scoped_non_demonstration" || m[2].Exploitability!="not_established" {
		t.Fatalf("unexpected matrix: %+v", m)
	}
	p := filepath.Join(t.TempDir(),"report.html")
	if err := WriteHTML(p,r); err != nil { t.Fatal(err) }
	b, err := os.ReadFile(p)
	if err != nil { t.Fatal(err) }
	s := string(b)
	if strings.Contains(s,"<script>") || !strings.Contains(s,"&lt;script&gt;") || !strings.Contains(s,"CWE-78") {
		t.Fatal("HTML evidence escaping or taxonomy failed")
	}
}
