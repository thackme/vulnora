package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestPatch17R4ExplicitWorkflowAllowlist(t *testing.T) {
	cases := map[string]string{
		"r4-serialization-input-surface":            "R4",
		"php-controlled-deserialization-vulnerable": "R4",
		"php-controlled-deserialization-secure":     "R4",
	}
	for id, want := range cases {
		if got := liveWorkflowAreas[id]; got != want {
			t.Fatalf("%q mapped to %q, want %q", id, got, want)
		}
	}
	if got := liveWorkflowAreas["third-party-deserialization-guess"]; got != "" {
		t.Fatalf("untrusted identity mapped: %q", got)
	}
}

func TestPatch17R4BundleEvidenceAndIntegrity(t *testing.T) {
	root := t.TempDir()
	target := "http://127.0.0.1:8080/"
	type check struct {
		id      string
		outcome string
		finding bool
		file    string
	}
	cases := []check{
		{"php-controlled-deserialization-vulnerable", "confirmed", true, "positive.json"},
		{"php-controlled-deserialization-secure", "assessed_no_finding", false, "negative.json"},
	}
	entries := []LiveEntry{}
	for _, tc := range cases {
		s := liveScan{Target: target, Status: "completed", Scope: "path",
			WorkflowOutcomes:     []liveWorkflow{{ID: tc.id, Outcome: "result_observed"}},
			ParameterAssessments: []liveAssessment{{Workflow: tc.id, Outcome: tc.outcome, Reason: "fixture control executed"}},
		}
		if !tc.finding {
			s.WorkflowOutcomes[0].Outcome = "assessed_no_finding"
		}
		if tc.finding {
			s.Findings = []liveFinding{{RuleID: tc.id, Status: "confirmed", URL: target + "deser-vulnerable.php"}}
		}
		// Unknown IDs must never be added to a vulnerability-area evidence set.
		s.WorkflowOutcomes = append(s.WorkflowOutcomes, liveWorkflow{ID: "untrusted-extra", Outcome: "confirmed"})
		raw, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, tc.file), raw, 0600); err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(raw)
		entries = append(entries, LiveEntry{File: tc.file, SHA256: hex.EncodeToString(digest[:]), Target: target, ScanStatus: "completed"})
	}
	bundle := EvidenceBundle{SchemaVersion: 1, DeploymentID: "r4-lab", Evidence: entries}
	contents, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "r4-bundle.json"), contents, 0600); err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(contents)
	dep := Deployment{ID: "r4-lab", EvidenceFile: "r4-bundle.json", EvidenceSHA256: hex.EncodeToString(h[:]), CheckIDs: []string{"R4"}}
	got, err := loadLiveBundle(root, dep)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 5 {
		t.Fatalf("want 5 mapped records (positive 3, negative 2), got %d: %#v", len(got), got)
	}
	positive, negative, unknown := 0, 0, 0
	for _, e := range got {
		if e.CheckID != "R4" || e.DeploymentID != "r4-lab" || e.File == "" || e.SHA256 == "" {
			t.Fatalf("wrong provenance or area: %+v", e)
		}
		if e.WorkflowID == "untrusted-extra" {
			unknown++
		}
		if e.EvidenceKind == "parameter_assessment" && e.Outcome == "confirmed" {
			positive++
		}
		if e.EvidenceKind == "parameter_assessment" && e.Outcome == "assessed_no_finding" {
			negative++
		}
	}
	if positive != 1 || negative != 1 || unknown != 0 {
		t.Fatalf("incorrect positive/negative/untrusted counts %d,%d,%d", positive, negative, unknown)
	}
	if err := os.WriteFile(filepath.Join(root, "negative.json"), []byte(`{"tampered":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadLiveBundle(root, dep); err == nil {
		t.Fatal("tampered nested report was accepted")
	}
}
