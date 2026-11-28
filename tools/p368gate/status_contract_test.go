package main

import "testing"

func TestScopeAcceptedStatusCountedCorrectly(t *testing.T) {
	s := scope{}

	for i := 0; i < 31; i++ {
		status := "pending"
		if i < 3 {
			status = "accepted"
		}

		s.Entries = append(s.Entries, struct {
			ID     string `json:"id"`
			Status string `json:"status"`
		}{
			ID:     "T",
			Status: status,
		})
	}

	result, err := run(fixture(t, s), nil, "", "")
	if err != nil {
		t.Fatal(err)
	}

	if result.PendingScope != 28 {
		t.Fatalf("expected 28 pending, got %d", result.PendingScope)
	}

	if result.Decision != "review_required" {
		t.Fatalf("unexpected release approval: %s", result.Decision)
	}
}
