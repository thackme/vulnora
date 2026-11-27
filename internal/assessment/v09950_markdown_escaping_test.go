package assessment

import (
	"strings"
	"testing"
)

func TestV09950MarkdownEscapesUntrustedHTMLCells(t *testing.T) {
	r := UnifiedReport{Potential: []EvidenceEntry{{Category: `<img src=x onerror=alert(1)>`, Classification: "potential", Evidence: "a|b <script>alert(1)</script> & safely recorded", SourceFile: "scan.json"}}}
	md := r.Markdown()
	for _, fragment := range []string{"&lt;img", "&lt;script&gt;", "&amp; safely recorded", `a\|b`} {
		if !strings.Contains(md, fragment) {
			t.Errorf("escaped value missing: %s", fragment)
		}
	}
	if strings.Contains(md, "<script>") || strings.Contains(md, "<img") {
		t.Fatal("raw HTML from report escaped incorrectly")
	}
}
