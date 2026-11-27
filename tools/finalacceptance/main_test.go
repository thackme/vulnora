package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestAuditFailClosedOnTamperAndVersion(t *testing.T) {
	d := t.TempDir()
	content := []byte(`{"target":"http://127.0.0.1"}`)
	_ = os.WriteFile(filepath.Join(d, "fixture.json"), content, 0600)
	s := source{File: "fixture.json", SHA256: fmt.Sprintf("%x", sha256.Sum256(content))}
	r := report{GeneratorVersion: "0.99.36", Mode: "offline_aggregation_no_network", Sources: []source{s}, Summary: map[string]int{"sources": 1}}
	m := manifest{Included: []string{"fixture.json"}, Summary: map[string]int{"sources": 1}}
	a := audit(d, r, m, true)
	if a.Status != "review_required" {
		t.Fatalf("expected human review not automatic approval, got %s", a.Status)
	}
	_ = os.WriteFile(filepath.Join(d, "fixture.json"), []byte("tampered"), 0600)
	if audit(d, r, m, true).Status != "automated_checks_failed" {
		t.Fatal("tampering must fail")
	}
	_ = os.WriteFile(filepath.Join(d, "fixture.json"), content, 0600)
	r.GeneratorVersion = "0.99.35"
	if audit(d, r, m, true).Status != "automated_checks_failed" {
		t.Fatal("version mismatch must fail")
	}
}
func TestAuditMissingManifestFail(t *testing.T) {
	a := audit(t.TempDir(), report{GeneratorVersion: "0.99.36", Mode: "offline_aggregation_no_network"}, manifest{Missing: []string{"missing.json"}}, true)
	if a.Status != "automated_checks_failed" {
		t.Fatal("missing source must fail")
	}
}

func TestReadJSONWithWindowsUTF8BOM(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "manifest.json")
	payload := append([]byte{0xEF, 0xBB, 0xBF}, []byte(`{"included":["fixture.json"],"summary":{"sources":1}}`)...)
	if err := os.WriteFile(p, payload, 0600); err != nil {
		t.Fatal(err)
	}
	var m manifest
	if err := readJSON(p, &m); err != nil {
		t.Fatalf("UTF-8 BOM must be accepted: %v", err)
	}
	if len(m.Included) != 1 || m.Summary["sources"] != 1 {
		t.Fatalf("bad decoded manifest: %#v", m)
	}
}

func TestReadJSONRejectsMalformedEvenWithBOM(t *testing.T) {
	p := filepath.Join(t.TempDir(), "malformed.json")
	if err := os.WriteFile(p, append([]byte{0xEF, 0xBB, 0xBF}, []byte(`{invalid`)...), 0600); err != nil {
		t.Fatal(err)
	}
	var m manifest
	if err := readJSON(p, &m); err == nil {
		t.Fatal("invalid JSON must fail")
	}
}
