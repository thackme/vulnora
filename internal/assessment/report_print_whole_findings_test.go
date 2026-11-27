package assessment

import (
    "os"
    "path/filepath"
    "strings"
    "testing"
)

// Browser print engines can split a finding even when its short provenance
// tail is protected. Preserve the complete article where the page permits.
func TestPrintKeepsWholeFindingsWhenTheyFit(t *testing.T) {
    report := UnifiedReport{
        Confirmed: []EvidenceEntry{
            {Category:"Controlled file inclusion canary",Classification:"confirmed",
            Endpoint:"http://127.0.0.1:8080/r1-fi-positive.php?page=default",
            Severity:"medium", Evidence:"Owned-file canary observed",
            Limitations:"No unrestricted file access established", SourceFile:"lab.json"},
        },
        Potential: []EvidenceEntry{
            {Category:"PHP technology disclosure",Classification:"potential",
            Endpoint:"http://127.0.0.1:8080/",Severity:"info",
            Evidence:"PHP header present",SourceFile:"lab.json"},
        },
    }
    out := filepath.Join(t.TempDir(), "report.html")
    if err := WriteHTML(out, report); err != nil { t.Fatal(err) }
    raw, err := os.ReadFile(out)
    if err != nil { t.Fatal(err) }
    html := string(raw)
    required := ".finding{margin:6pt 0 8pt;padding:0;border-top:1.5pt solid #244762;break-inside:avoid;page-break-inside:avoid}"
    if !strings.Contains(html, required) {
        t.Fatal("print rule must keep the complete finding together where it fits")
    }
    if strings.Count(html, `<article class="finding">`) != 2 {
        t.Fatal("print layout must not merge or remove distinct findings")
    }
    if !strings.Contains(html, "No unrestricted file access established") ||
        !strings.Contains(html, "PHP technology disclosure") ||
        !strings.Contains(html, "Evidence source:") {
        t.Fatal("print change lost source evidence or limitation")
    }
}
