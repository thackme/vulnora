package assessment

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// P368 M6/P15: exercise the real offline aggregation and all three output
// formats against the same supplied evidence. This is not a scan or approval.
func TestP368RequiredFieldsAcrossJSONMarkdownHTML(t *testing.T) {
	dir := t.TempDir()
	input := testReport(t, dir, "source.json", `{"target":"http://127.0.0.1:8080/lab/","status":"completed","findings":[{"vulnerability_id":"php.sql_boolean_injection","category":"SQL injection","name":"SQL injection","status":"confirmed","severity":"medium","url":"http://127.0.0.1:8080/lab/item?id=1","evidence":"controlled boolean difference <script>alert(1)</script>","impact_scope":"Read-only data-dependent response in isolated fixture","exploitability":"bounded_boolean_query_influence_demonstrated","remediation":"Use prepared statements and validate input"}]}`)
	report, err := BuildUnifiedReport([]string{input}, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(report.AssessmentMatrix) != 1 {
		t.Fatalf("expected one matrix row: %+v", report.AssessmentMatrix)
	}
	m := report.AssessmentMatrix[0]
	if m.Endpoint != "http://127.0.0.1:8080/lab/item?id=1" || m.Category != "SQL injection" || m.Evidence == "" || m.Confidence == "" || m.ImpactScope == "" || m.Remediation == "" {
		t.Fatalf("M6 required fields incomplete: %+v", m)
	}
	paths := map[string]string{"json": filepath.Join(dir, "output.json"), "markdown": filepath.Join(dir, "output.md"), "html": filepath.Join(dir, "output.html")}
	payload, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths["json"], payload, 0600); err != nil {
		t.Fatal(err)
	}
	if err := WriteMarkdown(paths["markdown"], report); err != nil {
		t.Fatal(err)
	}
	if err := WriteHTML(paths["html"], report); err != nil {
		t.Fatal(err)
	}
	var fromJSON UnifiedReport
	if err := json.Unmarshal(payload, &fromJSON); err != nil {
		t.Fatal(err)
	}
	if len(fromJSON.AssessmentMatrix) != 1 || fromJSON.AssessmentMatrix[0].Endpoint != m.Endpoint {
		t.Fatal("JSON matrix not preserved")
	}
	md, err := os.ReadFile(paths["markdown"])
	if err != nil {
		t.Fatal(err)
	}
	html, err := os.ReadFile(paths["html"])
	if err != nil {
		t.Fatal(err)
	}
	for format, content := range map[string]string{"markdown": string(md), "html": string(html)} {
		for _, value := range []string{m.Endpoint, m.Category, m.ImpactScope, m.Remediation} {
			if !strings.Contains(content, value) {
				t.Errorf("%s missing required field %q", format, value)
			}
		}
	}
	if !strings.Contains(string(md), m.Confidence) || !strings.Contains(string(html), humanAssessmentLabel(m.Confidence)) {
		t.Fatal("confidence missing from machine-readable or presentation format")
	}
	if !strings.Contains(string(md), "controlled boolean difference") || !strings.Contains(string(html), "controlled boolean difference") {
		t.Fatal("evidence missing from presentation")
	}
	if strings.Contains(string(html), "<script>alert(1)</script>") || !strings.Contains(string(html), "&lt;script&gt;") {
		t.Fatal("HTML did not escape untrusted evidence")
	}
}
