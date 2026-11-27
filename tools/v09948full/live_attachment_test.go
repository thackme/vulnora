package main

import "testing"

func TestAttachLiveEvidenceAllKinds(t *testing.T) {
	areas := map[string]*Area{"R2": {ID: "R2"}, "R9": {ID: "R9"}}
	live := []LiveEvidence{
		{CheckID: "R2", EvidenceKind: "workflow_outcome", Outcome: "result_observed"},
		{CheckID: "R2", EvidenceKind: "parameter_assessment", Outcome: "inconclusive"},
		{CheckID: "R2", EvidenceKind: "advisory_assessment", AdvisoryID: "CVE-2026-109618", Outcome: "potential"},
		{CheckID: "R9", EvidenceKind: "finding", Outcome: "confirmed"},
	}
	attached, err := attachLiveEvidence(areas, live)
	if err != nil {
		t.Fatal(err)
	}
	if attached != len(live) {
		t.Fatalf("expected %d attached, got %d", len(live), attached)
	}
	total := 0
	for _, area := range areas {
		total += len(area.LiveEvidence)
	}
	if total != len(live) {
		t.Fatalf("evidence silently discarded: expected %d, got %d", len(live), total)
	}
	if len(areas["R2"].LiveEvidence) != 3 {
		t.Fatal("R2 evidence missing")
	}
	if areas["R2"].LiveEvidence[2].Outcome != "potential" {
		t.Fatal("advisory classification changed")
	}
}

func TestAttachLiveEvidenceRejectUnknownKind(t *testing.T) {
	areas := map[string]*Area{"R2": {ID: "R2"}}
	live := []LiveEvidence{{CheckID: "R2", EvidenceKind: "workflow_outcome"}, {CheckID: "R2", EvidenceKind: "unsupported_kind"}}
	if _, err := attachLiveEvidence(areas, live); err == nil {
		t.Fatal("unknown evidence kind accepted")
	}
	if len(areas["R2"].LiveEvidence) != 0 {
		t.Fatal("partial evidence attachment occurred")
	}
}

func TestAttachLiveEvidenceRejectUnknownArea(t *testing.T) {
	areas := map[string]*Area{"R2": {ID: "R2"}}
	live := []LiveEvidence{{CheckID: "R99", EvidenceKind: "advisory_assessment"}}
	if _, err := attachLiveEvidence(areas, live); err == nil {
		t.Fatal("unknown requirement area accepted")
	}
}
