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

func writeLiveTest(t *testing.T, dir, name string, value any) string {
	t.Helper()
	b, e := json.Marshal(value)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(dir, name), b, 0600); e != nil {
		t.Fatal(e)
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
func TestLiveEvidenceBundleVerification(t *testing.T) {
	d := t.TempDir()
	scan := liveScan{Target: "http://127.0.0.1/test/", Status: "completed", Scope: "path", ParameterAssessments: []liveAssessment{{Workflow: "phpinfo-workflow", Outcome: "public_exposure_confirmed", URL: "http://127.0.0.1/test/phpinfo.php"}, {Workflow: "r2-cgi-prerequisite", Outcome: "inconclusive"}}, Findings: []liveFinding{{RuleID: "phpinfo-workflow", Status: "confirmed"}}}
	h := writeLiveTest(t, d, "scan.json", scan)
	bundle := EvidenceBundle{SchemaVersion: 1, DeploymentID: "win", Evidence: []LiveEntry{{File: "scan.json", SHA256: h, Target: scan.Target, ScanStatus: "completed"}}}
	bh := writeLiveTest(t, d, "bundle.json", bundle)
	dep := Deployment{ID: "win", EvidenceFile: "bundle.json", EvidenceSHA256: bh, CheckIDs: []string{"R2", "R9"}}
	items, e := loadLiveBundle(d, dep)
	if e != nil {
		t.Fatal(e)
	}
	found := false
	for _, item := range items {
		if item.CheckID == "R9" && item.EvidenceKind == "finding" && item.Outcome == "confirmed" {
			found = true
		}
		if item.CheckID == "R2" && item.Outcome == "confirmed" {
			t.Fatal("inconclusive CGI upgraded")
		}
	}
	if !found {
		t.Fatal("confirmed public exposure not mapped")
	}
	if err := os.WriteFile(filepath.Join(d, "scan.json"), []byte(`{"status":"completed"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, e = loadLiveBundle(d, dep); e == nil || !strings.Contains(e.Error(), "hash mismatch") {
		t.Fatalf("tampered report accepted: %v", e)
	}
}
func TestLiveEvidenceRejectWrongTargetAndPath(t *testing.T) {
	d := t.TempDir()
	scan := liveScan{Target: "http://127.0.0.1/a/", Status: "completed", Scope: "path"}
	h := writeLiveTest(t, d, "scan.json", scan)
	for _, entry := range []LiveEntry{{File: "../scan.json", SHA256: h, Target: scan.Target, ScanStatus: "completed"}, {File: "scan.json", SHA256: h, Target: "http://127.0.0.1/b/", ScanStatus: "completed"}} {
		b := EvidenceBundle{SchemaVersion: 1, DeploymentID: "win", Evidence: []LiveEntry{entry}}
		bh := writeLiveTest(t, d, "bundle.json", b)
		dep := Deployment{ID: "win", EvidenceFile: "bundle.json", EvidenceSHA256: bh, CheckIDs: []string{"R9"}}
		if _, err := loadLiveBundle(d, dep); err == nil {
			t.Fatalf("unsafe entry accepted: %+v", entry)
		}
	}
}

// New R3/R4 generic bounded workflows must be recognized by the ORIGINAL
// v0.99.48 live-evidence acceptance path, not only by the separate P368 tool.
// These are parameter assessments, not automatically confirmed findings.
func TestLiveEvidenceGenericR3R4BoundedControls(t *testing.T) {
	d := t.TempDir()
	s := liveScan{Target: "http://127.0.0.1:8080/lab/", Status: "completed", Scope: "path",
		ParameterAssessments: []liveAssessment{
			{Workflow: "r3-generic-upload-policy-bounded", Outcome: "retrieval_observed", URL: "http://127.0.0.1:8080/lab/upload.php", Reason: "inert retrieval control"},
			{Workflow: "r4-php-serialized-post-bounded", Outcome: "observed", URL: "http://127.0.0.1:8080/lab/reader.php", Reason: "inert object wakeup only"},
		},
		WorkflowOutcomes: []liveWorkflow{
			{ID: "r3-generic-upload-policy-bounded", Outcome: "retrieval_observed"},
			{ID: "r4-php-serialized-post-bounded", Outcome: "applicability_observed"},
		},
	}
	h := writeLiveTest(t, d, "scan.json", s)
	b := EvidenceBundle{SchemaVersion: 1, DeploymentID: "local", Evidence: []LiveEntry{{File: "scan.json", SHA256: h, Target: s.Target, ScanStatus: "completed"}}}
	bh := writeLiveTest(t, d, "bundle.json", b)
	items, err := loadLiveBundle(d, Deployment{ID: "local", EvidenceFile: "bundle.json", EvidenceSHA256: bh, CheckIDs: []string{"R3", "R4"}})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, item := range items {
		if item.EvidenceKind == "finding" || item.Outcome == "confirmed" {
			t.Fatalf("bounded control improperly promoted: %+v", item)
		}
		if item.EvidenceKind == "parameter_assessment" {
			seen[item.CheckID+":"+item.Outcome] = true
		}
	}
	if !seen["R3:retrieval_observed"] || !seen["R4:observed"] {
		t.Fatalf("missing bounded generic control evidence: %+v", items)
	}
	// An R3/R4 control must not appear when the deployment's check allowlist
	// does not authorize that requirement area.
	onlyR3, err := loadLiveBundle(d, Deployment{ID: "local", EvidenceFile: "bundle.json", EvidenceSHA256: bh, CheckIDs: []string{"R3"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range onlyR3 {
		if item.CheckID == "R4" {
			t.Fatal("R4 leaked past deployment check allowlist")
		}
	}
}
