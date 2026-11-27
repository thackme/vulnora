package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestP36FixedRangeAdvisoryIsNonConfirmatory(t *testing.T) {
	for _, tc := range []struct {
		name    string
		status  string
		wantErr bool
	}{
		{"fixed_range_not_demonstrated", "not_demonstrated", false},
		{"unsupported_confirmed", "confirmed", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			target := "http://127.0.0.1:8093/r2-session-progress.php"

			scan := map[string]any{
				"target": target,
				"status": "completed",
				"scope":  "path",
				"advisory_assessments": []any{
					map[string]any{
						"id":               "CVE-2026-109618",
						"observed_version": "8.5.12",
						"version_status":   "upstream_fixed_range",
						"exposure_status":  tc.status,
						"confidence":       "medium",
						"reason":           "Version correlation only",
					},
				},
			}

			raw, err := json.Marshal(scan)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, "scan.json"), raw, 0600); err != nil {
				t.Fatal(err)
			}
			scanHash := sha256.Sum256(raw)

			bundle := map[string]any{
				"schema_version": 1,
				"deployment_id":  "p36-test",
				"environment":    map[string]any{},
				"evidence": []any{
					map[string]any{
						"file":        "scan.json",
						"sha256":      hex.EncodeToString(scanHash[:]),
						"target":      target,
						"scan_status": "completed",
					},
				},
			}

			bundleRaw, err := json.Marshal(bundle)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, "bundle.json"), bundleRaw, 0600); err != nil {
				t.Fatal(err)
			}
			bundleHash := sha256.Sum256(bundleRaw)

			dep := Deployment{
				ID:             "p36-test",
				EvidenceFile:   "bundle.json",
				EvidenceSHA256: hex.EncodeToString(bundleHash[:]),
				CheckIDs:       []string{"R2"},
			}

			evidence, err := loadLiveBundle(root, dep)

			if tc.wantErr {
				if err == nil {
					t.Fatal("unsupported advisory status was accepted")
				}
				return
			}

			if err != nil {
				t.Fatal(err)
			}
			if len(evidence) != 1 {
				t.Fatalf("expected one advisory record, got %d", len(evidence))
			}
			e := evidence[0]
			if e.CheckID != "R2" ||
				e.EvidenceKind != "advisory_assessment" ||
				e.Outcome != "not_demonstrated" ||
				e.VersionStatus != "upstream_fixed_range" {
				t.Fatalf("incorrect fixed-range advisory mapping: %+v", e)
			}
		})
	}
}
