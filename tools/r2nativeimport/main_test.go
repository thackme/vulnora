package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEvidenceGate(t *testing.T) {
	d := t.TempDir()
	json := `[{"version":"8.3.36","log":"nonasan-8.3.36.log","exit_code":"1"},{"version":"8.3.37","log":"nonasan-8.3.37.log","exit_code":"0"}]`
	if err := os.WriteFile(filepath.Join(d, "nonasan-results.json"), []byte(json), 0600); err != nil {
		t.Fatal(err)
	}
	mk := func(ver string, fails, passes int) string {
		return "PHP_VERSION : " + ver + "\nTEST 1/1 [sapi/fpm/tests/" + testName + "]\nTests skipped : 0\nTests failed : " + string(rune('0'+fails)) + "\nTests passed : " + string(rune('0'+passes)) + "\n"
	}
	os.WriteFile(filepath.Join(d, "nonasan-8.3.36.log"), []byte(mk("8.3.36", 1, 0)), 0600)
	os.WriteFile(filepath.Join(d, "nonasan-8.3.37.log"), []byte(mk("8.3.37", 0, 1)), 0600)
	dp := filepath.Join(d, "failed.diff")
	os.WriteFile(dp, []byte("001- bool(true)\n001+ ERROR: The WARNING does not match expected message\n002+ ERROR: The NOTICE does not match expected message\n003+ bool(false)"), 0600)
	r, err := evaluate(d, dp)
	if err != nil {
		t.Fatal(err)
	}
	if r.Native.AffectedResult != "failed" || r.Native.FixedResult != "passed" || r.Native.NativeMemoryEffect != "not_established" {
		t.Fatalf("unexpected report: %+v", r)
	}
	// Windows PowerShell 5.1 writes UTF-8 BOM in JSON; preserve acceptance.
	if err := os.WriteFile(filepath.Join(d, "nonasan-results.json"), append([]byte{0xEF, 0xBB, 0xBF}, []byte(json)...), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := evaluate(d, dp); err != nil {
		t.Fatalf("PowerShell UTF-8 BOM must be accepted: %v", err)
	}
	os.WriteFile(dp, []byte("unrelated failure"), 0600)
	if _, err := evaluate(d, dp); err == nil {
		t.Fatal("unrelated failure must be rejected")
	}
	os.WriteFile(dp, []byte("001- bool(true)\n001+ ERROR: The WARNING does not match expected message\n002+ ERROR: The NOTICE does not match expected message\n003+ bool(false)"), 0600)
	os.WriteFile(filepath.Join(d, "nonasan-8.3.37.log"), []byte(strings.ReplaceAll(mk("8.3.37", 0, 1), "Tests passed : 1", "Tests passed : 0")), 0600)
	if _, err := evaluate(d, dp); err == nil {
		t.Fatal("missing positive test must be rejected")
	}
}
