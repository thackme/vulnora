package assessment

import (
    "os"
    "path/filepath"
    "strings"
    "testing"
)

func TestReportCWENamesOnlyInDetails(t *testing.T) {
    r := UnifiedReport{
        Confirmed: []EvidenceEntry{{
            VulnerabilityID: "php.unsafe_object_deserialization",
            Category: "Controlled PHP object instantiation during deserialization",
            Classification: "confirmed", Severity: "medium", SourceFile: "scan.json",
        }},
        Potential: []EvidenceEntry{{
            VulnerabilityID: "php.technology_disclosure",
            Category: "PHP technology disclosure", Classification: "potential", SourceFile: "scan.json",
        }},
    }
    p := filepath.Join(t.TempDir(), "report.html")
    if err := WriteHTML(p, r); err != nil { t.Fatal(err) }
    b, err := os.ReadFile(p)
    if err != nil { t.Fatal(err) }
    html := string(b)
    begin := strings.Index(html, `<section id="findings-summary">`)
    end := strings.Index(html, `<section id="findings">`)
    if begin < 0 || end < begin { t.Fatal("finding table boundaries missing") }
    summary := html[begin:end]
    if strings.Contains(summary, `<th>CWE</th>`) || strings.Contains(summary, "CWE-502:") || !strings.Contains(summary, `<th>CVSS</th>`) || strings.Contains(summary, `colspan="7"`) {
        t.Fatal("CWE should not be displayed in the HTML summary table")
    }
    detail := html[end:]
    for _, want := range []string{
        "CWE-502: Deserialization of Untrusted Data",
        "A08:2025 Software or Data Integrity Failures",
        "<strong>CWE:</strong>",
    } {
        if !strings.Contains(detail, want) { t.Fatalf("missing detailed CWE / OWASP: %q", want) }
    }
    md := r.Markdown()
    mdStart := strings.Index(md, "### Findings summary")
    mdEnd := strings.Index(md, "### F-01")
    if mdStart < 0 || mdEnd < mdStart { t.Fatal("Markdown section boundaries missing") }
    if strings.Contains(md[mdStart:mdEnd], "| CWE |") || strings.Contains(md[mdStart:mdEnd], "CWE-502:") {
        t.Fatal("CWE should not appear in Markdown findings summary table")
    }
    if !strings.Contains(md[mdEnd:], "**CWE:** CWE-502: Deserialization of Untrusted Data") {
        t.Fatal("CWE name missing from detailed Markdown findings")
    }
    if len(r.Confirmed) != 1 || len(r.Potential) != 1 {
        t.Fatal("source report evidence was modified")
    }
}
