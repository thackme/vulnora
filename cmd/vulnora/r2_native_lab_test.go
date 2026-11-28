package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestR2NativeLabModeFailsClosed(t *testing.T) {
	for _, target := range []string{
		"https://127.0.0.1:18136/runtime.php",
		"http://localhost:18136/runtime.php",
		"http://192.168.1.4:18136/runtime.php",
		"http://127.0.0.1:18137/runtime.php",
		"http://127.0.0.1:18136/runtime.php?unsafe=1",
	} {
		if err := validateR2NativeLabMode(target, "demo-results/native.json", true, true); err == nil {
			t.Fatalf("accepted forbidden native target %s", target)
		}
	}
	if err := validateR2NativeLabMode("http://127.0.0.1:18136/runtime.php", "x.json", false, true); err == nil {
		t.Fatal("accepted without active approval")
	}
	if err := validateR2NativeLabMode("http://127.0.0.1:18136/runtime.php", "x.json", true, false); err == nil {
		t.Fatal("accepted without lab authorization")
	}
}

func TestVerifyR2NativeAcceptanceRejectsForgedOrMissingArtifacts(t *testing.T) {
	root := t.TempDir()
	b := []byte("test")
	evidencePath := filepath.Join(root, "asan-test.txt")
	if err := os.WriteFile(evidencePath, b, 0600); err != nil {
		t.Fatal(err)
	}
	d := sha256.Sum256(b)
	a := r2NativeAcceptance{
		Requirement: "R2",
		Decision: "diagnostic_native_uaf_affected_fixed_comparison_passed",
		DiagnosticCriterionPass: true,
		AffectedPHP: "8.3.36",
		FixedPHP: "8.3.37",
		AllocatorConfiguration: "USE_ZEND_ALLOC=0 USE_TRACKED_ALLOC=1",
		Checks: map[string]bool{},
	}
	for i := 0; i < 14; i++ {
		a.Checks[string(rune('A'+i))] = true
	}
	for i := 0; i < 8; i++ {
		a.Artifacts = append(a.Artifacts, struct {
			Path string `json:"path"`
			Bytes int64 `json:"bytes"`
			SHA256 string `json:"sha256"`
		}{Path:evidencePath, Bytes:int64(len(b)), SHA256:hex.EncodeToString(d[:])})
	}
	manifest := filepath.Join(root, "acceptance.json")
	buf, err := json.Marshal(a)
	if err != nil {t.Fatal(err)}
	if err := os.WriteFile(manifest, buf, 0600); err != nil {t.Fatal(err)}
	if _, err := verifyR2NativeAcceptance(root, manifest); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("expected duplicate rejection, got %v", err)
	}
}
