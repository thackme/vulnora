package importer

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func open(t *testing.T, p string) *os.File {
	t.Helper()
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

func TestParseNucleiScopeStatusAndRedaction(t *testing.T) {
	r, err := ParseNuclei(open(t, "testdata/nuclei.jsonl"), "http://127.0.0.1:8080/", "nuclei.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Findings) != 2 || r.Skipped != 1 || r.ImportedFrom != "nuclei" || r.Status != "completed" {
		t.Fatalf("unexpected report %+v", r)
	}
	raw, _ := json.Marshal(r)
	for _, leak := range []string{"secret", "GET /phpinfo.php HTTP/1.1"} {
		if strings.Contains(string(raw), leak) {
			t.Fatalf("raw request/response leaked: %s", leak)
		}
	}
	for _, f := range r.Findings {
		if f.Status == "confirmed" {
			t.Fatalf("imported finding must never be confirmed: %+v", f)
		}
		switch f.RuleID {
		case "nuclei:phpinfo-files":
			if f.Status != "potential" || f.CWE != "CWE-200" || !strings.HasPrefix(f.Area, "R9") {
				t.Fatalf("phpinfo mapping wrong: %+v", f)
			}
		case "nuclei:tech-detect":
			if f.Status != "observed" {
				t.Fatalf("info severity should be observed: %+v", f)
			}
		}
	}
}

func TestParseZAPDropsFalsePositivesAndAttackStrings(t *testing.T) {
	r, err := ParseZAP(open(t, "testdata/zap.json"), "http://127.0.0.1:8080/", "zap.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Findings) != 2 {
		t.Fatalf("want 2 findings, got %+v", r.Findings)
	}
	raw, _ := json.Marshal(r)
	if strings.Contains(string(raw), "OR '1'='1") || strings.Contains(string(raw), "You have an error") || strings.Contains(string(raw), "<p>") {
		t.Fatalf("attack string, evidence or HTML leaked: %s", raw)
	}
	sql := r.Findings[1]
	if r.Findings[0].RuleID == "zap:40018" {
		sql = r.Findings[0]
	}
	if sql.CWE != "CWE-89" || !strings.HasPrefix(sql.Area, "R6") || sql.Parameter != "item" || sql.Severity != "high" || sql.Status != "potential" {
		t.Fatalf("SQL mapping wrong: %+v", sql)
	}
}

func TestTargetMustBeHTTP(t *testing.T) {
	if _, err := ParseZAP(strings.NewReader(`{"site":[]}`), "file:///etc", "x"); err == nil {
		t.Fatal("non-http target accepted")
	}
}
