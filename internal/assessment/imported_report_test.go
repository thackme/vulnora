package assessment

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestImportedFindingsNeverConfirmedAndKeepToolCWE(t *testing.T) {
	p := filepath.Join(t.TempDir(), "zap-import.json")
	body := `{"target":"http://127.0.0.1:8080/","status":"completed","imported_from":"zap","findings":[
	{"rule_id":"zap:40018","name":"SQL Injection","category":"[ZAP] SQL Injection (R6)","severity":"high","status":"confirmed","url":"http://127.0.0.1:8080/sql.php","parameter":"item","evidence":"ZAP rule 40018","cwe":"CWE-89","area":"R6 SQL injection","limitations":"third-party"}]}`
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	r, err := BuildUnifiedReport([]string{p}, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Confirmed) != 0 || len(r.Potential) != 1 {
		t.Fatalf("imported finding must land in potential only: confirmed=%d potential=%d", len(r.Confirmed), len(r.Potential))
	}
	e := r.Potential[0]
	if e.EvidenceOrigin != "imported_third_party_zap" || !strings.Contains(e.Category, "[ZAP]") {
		t.Fatalf("tool label missing: %+v", e)
	}
	cwe, owasp := taxonomy(e)
	if cwe != "CWE-89" || owasp != "A05:2025 Injection" {
		t.Fatalf("taxonomy %s %s", cwe, owasp)
	}
	bad := filepath.Join(t.TempDir(), "x.json")
	os.WriteFile(bad, []byte(`{"target":"http://h/","status":"completed","imported_from":"unknowntool","findings":[]}`), 0o644)
	if _, err := BuildUnifiedReport([]string{bad}, ""); err == nil {
		t.Fatal("unknown imported_from accepted")
	}
}
