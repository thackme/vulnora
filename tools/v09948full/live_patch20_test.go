package main

import "testing"

func TestPatch20R8LifecycleEvidenceMapping(t *testing.T) {
	if got := liveWorkflowAreas["r8-controlled-session-lifecycle"]; got != "R8" {
		t.Fatalf("R8 lifecycle mapping=%q, want R8", got)
	}
	if _, ok := liveWorkflowAreas["r8-untrusted-lifecycle"]; ok {
		t.Fatal("unexpected untrusted R8 mapping")
	}
}
