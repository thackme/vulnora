package assessment

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writePartialScan(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "scan.json")
	body := `{"target":"http://127.0.0.1:8080/","status":"partial","errors":["HTTP request ceiling reached; assessment coverage may be incomplete"],"findings":[]}`
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestUnifiedReportRejectsPartialByDefault(t *testing.T) {
	if _, err := BuildUnifiedReport([]string{writePartialScan(t)}, ""); err == nil {
		t.Fatal("partial scan must still be rejected by the default offline aggregation")
	}
}

func TestUnifiedReportAllowPartialStatesLimitation(t *testing.T) {
	r, err := BuildUnifiedReportWithOptions([]string{writePartialScan(t)}, "", UnifiedReportOptions{AllowPartial: true})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(r.Limitations, "\n")
	if !strings.Contains(joined, "PARTIAL scan") || !strings.Contains(joined, "request ceiling reached") {
		t.Fatalf("partial limitation not stated: %s", joined)
	}
	if len(r.Sources) != 1 || r.Sources[0].Status != "partial" {
		t.Fatalf("source status not preserved: %+v", r.Sources)
	}
}
