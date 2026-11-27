package main

import "testing"

func TestR2AdvisoryEvidenceMapping(t *testing.T) {
	dir := t.TempDir()

	scan := liveScan{
		Target: "http://127.0.0.1/lab/",
		Status: "completed",
		Scope:  "path",
		AdvisoryAssessments: []liveAdvisory{
			{
				ID:              "CVE-2026-109618",
				ObservedVersion: "8.2.12",
				VersionStatus:   "upstream_affected_range",
				ExposureStatus:  "potential",
				Confidence:      "medium",
				Reason:          "Prerequisites unverified",
			},
			{
				ID:             "CVE-2026-109619",
				ExposureStatus: "not_assessed",
				Confidence:     "low",
			},
			{
				ID:             "CVE-UNKNOWN",
				ExposureStatus: "potential",
			},
		},
	}

	hash := writeLiveTest(t, dir, "scan.json", scan)

	bundle := EvidenceBundle{
		SchemaVersion: 1,
		DeploymentID:  "xampp",
		Evidence: []LiveEntry{{
			File:       "scan.json",
			SHA256:     hash,
			Target:     scan.Target,
			ScanStatus: scan.Status,
		}},
	}

	bundleHash := writeLiveTest(t, dir, "bundle.json", bundle)

	deployment := Deployment{
		ID:             "xampp",
		EvidenceFile:   "bundle.json",
		EvidenceSHA256: bundleHash,
		CheckIDs:       []string{"R2"},
	}

	items, err := loadLiveBundle(dir, deployment)
	if err != nil {
		t.Fatal(err)
	}

	if len(items) != 2 {
		t.Fatalf("expected 2 advisory entries, got %d", len(items))
	}

	expected := map[string]string{
		"CVE-2026-109618": "potential",
		"CVE-2026-109619": "not_assessed",
	}

	for _, item := range items {
		if item.CheckID != "R2" ||
			item.EvidenceKind != "advisory_assessment" {
			t.Fatalf("wrong evidence classification: %+v", item)
		}

		if item.Outcome != expected[item.AdvisoryID] {
			t.Fatalf("incorrect advisory outcome: %+v", item)
		}

		if item.File != "scan.json" ||
			item.SHA256 != hash ||
			item.DeploymentID != deployment.ID {
			t.Fatalf("evidence provenance lost: %+v", item)
		}

		if item.Outcome == "confirmed" {
			t.Fatal("advisory promoted to confirmed")
		}
	}
}
