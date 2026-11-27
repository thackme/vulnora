package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestCategory(t *testing.T) {
	for _, tc := range []struct{ id, cat, want string }{{"php.file_path_control", "", "R1"}, {"", "SQL injection", "R6"}, {"php.unsafe_object_deserialization", "", "R4"}, {"php.configuration_exposure", "", "R9"}, {"", "Controlled path traversal", "R7"}} {
		if got := category(Item{VulnerabilityID: tc.id, Category: tc.cat}); got != tc.want {
			t.Errorf("%v got %q", tc, got)
		}
	}
}
func TestRejectAlteredSources(t *testing.T) {
	d := t.TempDir()
	b := []byte(`{"status":"completed"}`)
	os.WriteFile(filepath.Join(d, "src.json"), b, 0600)
	h := sha256.Sum256(b)
	src := []Source{{File: "src.json", SHA256: hex.EncodeToString(h[:])}}
	c := Consolidated{Sources: src, Confirmed: []Item{{Category: "SQL injection", SourceFile: "src.json"}}}
	scope := Scope{}
	scope.Entries = append(scope.Entries, struct {
		ID     string `json:"id"`
		Status string `json:"status"`
	}{ID: "R6", Status: "pending"})
	cb, _ := json.Marshal(c)
	sb, _ := json.Marshal(scope)
	os.WriteFile(filepath.Join(d, "report.json"), cb, 0600)
	os.WriteFile(filepath.Join(d, "scope.json"), sb, 0600)
	r, e := run(d, filepath.Join(d, "report.json"), filepath.Join(d, "scope.json"), "")
	if e != nil || r.Areas[5].Confirmed != 1 || r.Decision != "review_required" {
		t.Fatalf("unexpected %v %v", r, e)
	}
	os.WriteFile(filepath.Join(d, "src.json"), []byte("tampered"), 0600)
	if _, e = run(d, filepath.Join(d, "report.json"), filepath.Join(d, "scope.json"), ""); e == nil {
		t.Fatal("tamper accepted")
	}
}
func TestUnsafePath(t *testing.T) {
	if checkEvidence(t.TempDir(), "../secret", "abc") == nil {
		t.Fatal("traversal accepted")
	}
}
