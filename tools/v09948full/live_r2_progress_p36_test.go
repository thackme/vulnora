package main

import "testing"

func TestP36SessionProgressMapsToR2(t *testing.T) {
	if got := liveWorkflowAreas["r2-session-upload-progress"]; got != "R2" {
		t.Fatalf("session progress mapped to %q, want R2", got)
	}

	for _, id := range []string{
		"r2-cgi-prerequisite",
		"php2shell-memory-advisory",
		"php2shell-stale-state-advisory",
	} {
		if got := liveWorkflowAreas[id]; got != "R2" {
			t.Fatalf("%s mapped to %q, want R2", id, got)
		}
	}
}
