package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func testScan(t *testing.T, dir, area, outcome string) string {
	t.Helper()
	i := map[string]int{"R3": 0, "R4": 1, "R8": 2}[area]
	b, _ := json.Marshal(map[string]any{"target": "http://127.0.0.1:8080/lab/", "status": "completed", "scope": "path", "parameter_assessments": []any{map[string]string{"workflow": checks[i].Workflow, "outcome": outcome}}})
	p := filepath.Join(dir, area+".json")
	if e := os.WriteFile(p, b, 0600); e != nil {
		t.Fatal(e)
	}
	return p
}
func setup(t *testing.T) (string, string, [3]string) {
	t.Helper()
	d := t.TempDir()
	m, _ := json.Marshal(manifest{SchemaVersion: 1, Deployments: []deployment{{ID: "historical", EvidenceFile: "historic.json"}}})
	p := filepath.Join(d, "original.json")
	if e := os.WriteFile(p, m, 0600); e != nil {
		t.Fatal(e)
	}
	return d, p, [3]string{testScan(t, d, "R3", "retrieval_observed"), testScan(t, d, "R4", "observed"), testScan(t, d, "R8", "controls_observed")}
}
func TestAttachPreservesHistoricalAndHashes(t *testing.T) {
	d, m, p := setup(t)
	if e := generate(d, m, p); e != nil {
		t.Fatal(e)
	}
	raw, e := os.ReadFile(filepath.Join(d, "release", "v09948-deployments-p368.json"))
	if e != nil {
		t.Fatal(e)
	}
	var out manifest
	if e = json.Unmarshal(raw, &out); e != nil {
		t.Fatal(e)
	}
	if len(out.Deployments) != 2 || out.Deployments[0].ID != "historical" || out.Deployments[1].Reviewer != "self-review-pending-independent-approval" {
		t.Fatalf("bad manifest: %+v", out)
	}
	bb, e := os.ReadFile(filepath.Join(d, out.Deployments[1].EvidenceFile))
	if e != nil || digest(bb) != out.Deployments[1].EvidenceSHA256 {
		t.Fatal("bad bundle digest", e)
	}
	var b bundle
	if e = json.Unmarshal(bb, &b); e != nil {
		t.Fatal(e)
	}
	for _, entry := range b.Evidence {
		rb, e := os.ReadFile(filepath.Join(d, entry.File))
		if e != nil || digest(rb) != entry.SHA256 {
			t.Fatalf("bad scan digest %s: %v", entry.File, e)
		}
	}
}
func TestRejectNonqualifyingAndTamperedTargets(t *testing.T) {
	d, m, p := setup(t)
	p[1] = testScan(t, d, "R4", "inconclusive")
	if e := generate(d, m, p); e == nil {
		t.Fatal("inconclusive R4 accepted")
	}
	if _, e := os.Stat(filepath.Join(d, "p368-attached-r3.json")); !os.IsNotExist(e) {
		t.Fatal("partial files written")
	}
	p[1] = testScan(t, d, "R4", "observed")
	raw, _ := os.ReadFile(p[2])
	var s map[string]any
	_ = json.Unmarshal(raw, &s)
	s["target"] = "http://example.com/"
	bad, _ := json.Marshal(s)
	_ = os.WriteFile(p[2], bad, 0600)
	if e := generate(d, m, p); e == nil {
		t.Fatal("nonloopback accepted")
	}
}
