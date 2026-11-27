package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTemplateIsCompleteAndPending(t *testing.T) {
	c := template()
	if len(c.Entries) != 31 {
		t.Fatalf("got %d", len(c.Entries))
	}
	o := evaluate(c, t.TempDir())
	if o.Status != "review_required" || o.Accepted != 0 || o.Total != 31 {
		t.Fatalf("%+v", o)
	}
}
func TestDuplicateRequirementFailClosed(t *testing.T) {
	c := template()
	c.Entries = append(c.Entries, c.Entries[0])
	o := evaluate(c, t.TempDir())
	if o.Status == "ready_for_release_review" {
		t.Fatal("duplicate accepted")
	}
}
func TestTamperedScopeFailClosed(t *testing.T) {
	c := template()
	c.Entries[0].Requirement = "weaker requirement"
	o := evaluate(c, t.TempDir())
	if o.Results[0].Status == "accepted" {
		t.Fatal("tamper accepted")
	}
}
func TestEvidenceHashAndPath(t *testing.T) {
	root := t.TempDir()
	os.WriteFile(filepath.Join(root, "ok.json"), []byte("ok"), 0600)
	h := fmt.Sprintf("%x", sha256.Sum256([]byte("ok")))
	c := template()
	for i := range c.Entries {
		e := &c.Entries[i]
		e.Status = "accepted"
		e.Reviewer = "reviewer"
		e.ReviewedAt = "2026-11-23"
		e.ApprovalReference = "approved-record"
		e.Evidence = []string{"ok.json"}
		e.EvidenceSHA256 = []string{h}
		e.TestEvidence = []string{"ok.json"}
	}
	o := evaluate(c, root)
	if o.Status != "ready_for_release_review" {
		t.Fatal(o.Status)
	}
	c.Entries[0].EvidenceSHA256[0] = strings.Repeat("0", 64)
	o = evaluate(c, root)
	if o.Status == "ready_for_release_review" {
		t.Fatal("tampered evidence accepted")
	}
	c.Entries[0].Evidence = []string{"../outside"}
	o = evaluate(c, root)
	if o.Status == "ready_for_release_review" {
		t.Fatal("escaped path accepted")
	}
}
