package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestV09950EvidenceReportRejectsOutputCollision(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "scan.json")
	if err := os.WriteFile(source, []byte(`{"target":"http://127.0.0.1/","status":"completed"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := validateEvidenceReportPaths([]string{source}, "", source, filepath.Join(dir, "out.md")); err == nil {
		t.Fatal("source overwrite accepted")
	}
	if err := validateEvidenceReportPaths([]string{source}, "", filepath.Join(dir, "out.json"), filepath.Join(dir, "out.json")); err == nil {
		t.Fatal("output collision accepted")
	}
	manual := filepath.Join(dir, "manual.json")
	if err := os.WriteFile(manual, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := validateEvidenceReportPaths([]string{source}, manual, filepath.Join(dir, "out.json"), manual); err == nil {
		t.Fatal("manual evidence overwrite accepted")
	}
	if err := validateEvidenceReportPaths([]string{source}, manual, filepath.Join(dir, "out.json"), filepath.Join(dir, "out.md"), filepath.Join(dir, "out.html")); err != nil {
		t.Fatal(err)
	}
}

func TestV09950EvidenceReportRejectsSymlinkOverwrite(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "source.json")
	if err := os.WriteFile(source, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(dir, "alias.json")
	if err := os.Symlink(source, alias); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := validateEvidenceReportPaths([]string{source}, "", alias); err == nil {
		t.Fatal("symlink source overwrite accepted")
	}
}
