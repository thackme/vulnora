package authdiscovery

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const dvwaRecordRE = `(?is)First\s*name\s*:\s*([^<\r\n]+)\s*<br\s*/?>\s*Surname\s*:\s*([^<\r\n]+)`

func TestSemanticDifferentialIgnoresReflectedInputs(t *testing.T) {
	body := func(input, record string) string {
		return `<html><div class="submitted">` + input + `</div><pre>` + record + `</pre></html>`
	}
	record := `ID: 1<br />First name: admin<br />Surname: admin`
	bodies := []string{
		body("1", record), body("1 AND 1=1", record), body("1 AND 1=2", "No records"), body("99999", "No records"),
	}
	if bodies[0] == bodies[1] || bodies[2] == bodies[3] {
		t.Fatal("fixture should have distinct full responses")
	}
	ev, err := EvaluateSemanticRecords(bodies, dvwaRecordRE)
	if err != nil || !ev.ControlRelationshipVerified {
		t.Fatalf("expected semantic differential, %+v %v", ev, err)
	}
	if len(ev.RecordCounts) != 4 || ev.RecordCounts[0] != 1 || ev.RecordCounts[1] != 1 || ev.RecordCounts[2] != 0 || ev.RecordCounts[3] != 0 {
		t.Fatalf("unexpected counts: %+v", ev)
	}
	for _, value := range ev.RecordDigests {
		if strings.Contains(value, "admin") {
			t.Fatal("secret record value leaked")
		}
	}
}
func TestSemanticControlsRejectFalsePositives(t *testing.T) {
	cases := [][]string{
		{"not found", "not found", "not found", "not found"},
		{"First name: admin<br/>Surname: admin", "First name: guest<br/>Surname: guest", "none", "none"},
		{"First name: admin<br/>Surname: admin", "First name: admin<br/>Surname: admin", "First name: guest<br/>Surname: guest", "none"},
	}
	for _, bodies := range cases {
		ev, err := EvaluateSemanticRecords(bodies, dvwaRecordRE)
		if err != nil || ev.ControlRelationshipVerified {
			t.Fatalf("incorrect positive: %+v %v", ev, err)
		}
	}
	for _, pattern := range []string{"", "<pre>.*</pre>", "(", "^"} {
		if _, err := EvaluateSemanticRecords([]string{"a", "b", "c", "d"}, pattern); err == nil {
			t.Fatalf("accepted invalid pattern %q", pattern)
		}
	}
}
func TestLoadSemanticRulesBOMAndStrictFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.json")
	b := append([]byte{0xef, 0xbb, 0xbf}, []byte(`{"record_pattern":"First name: ([^<]+)"}`)...)
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	rules, err := LoadSemanticRules(path)
	if err != nil || rules.RecordPattern == "" {
		t.Fatalf("BOM load failed: %+v %v", rules, err)
	}
	if err := os.WriteFile(path, []byte(`{"record_pattern":"(x)","execute":"something"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSemanticRules(path); err == nil {
		t.Fatal("unknown keys should be rejected")
	}
}
