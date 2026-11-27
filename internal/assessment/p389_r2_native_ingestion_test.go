package assessment

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestR2NativeRegressionIsObservationNotExploit(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "native.json")
	raw := `{"target":"local PHP-FPM regression fixtures (8.3.36 vs 8.3.37)","status":"completed","assessment":"local_r2_worker_lifecycle_regression","native_r2_regression":{"advisory_id":"CVE-2026-129481","test_commit":"e5f75febc8e5e843e298c254be11ba85d5109efe","affected_version":"8.3.36","fixed_version":"8.3.37","affected_result":"failed","fixed_result":"passed","affected_log_sha256":"` + strings.Repeat("a", 64) + `","fixed_log_sha256":"` + strings.Repeat("b", 64) + `","diff_sha256":"` + strings.Repeat("c", 64) + `","failure_detail":"expected bool(true), actual bool(false)","native_memory_effect":"not_established","remote_exploitability":"not_established"}}`
	if err := os.WriteFile(f, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	r, err := BuildUnifiedReport([]string{f}, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Confirmed) != 0 || len(r.Potential) != 0 {
		t.Fatalf("native regression promoted to finding: %+v", r)
	}
	found := false
	for _, o := range r.Observations {
		if strings.Contains(o.Category, "worker shutdown") {
			found = true
			if o.Exploitability != "not_established" || !strings.Contains(o.Limitations, "No ASan") {
				t.Fatalf("unbounded exploit claim: %+v", o)
			}
		}
	}
	if !found {
		t.Fatal("no regression observation")
	}
	bad := strings.Replace(raw, `"native_memory_effect":"not_established"`, `"native_memory_effect":"confirmed_use_after_free"`, 1)
	os.WriteFile(f, []byte(bad), 0600)
	if _, err := BuildUnifiedReport([]string{f}, ""); err == nil {
		t.Fatal("forged native exploit must be rejected")
	}
}
