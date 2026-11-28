package scanner

import (
	"testing"

	"github.com/YOUR_USERNAME/php-assessment/internal/workflow"
)

func TestPrioritizeDVWABoundedCommand(t *testing.T) {
	defs := []workflow.Definition{
		{ID: "dvwa-sql-blind-status"},
		{ID: "generic-sql-get"},
		{ID: "r5-dvwa-command-bounded", Steps: []workflow.Step{{Use: "verify.dvwa_command_bounded"}}},
		{ID: "r8-session-access-evidence"},
	}
	ordered := prioritizeDVWABoundedCommand(defs, true)
	want := []string{"r5-dvwa-command-bounded", "dvwa-sql-blind-status", "generic-sql-get", "r8-session-access-evidence"}
	if len(ordered) != len(want) {
		t.Fatalf("unexpected workflow count: %d", len(ordered))
	}
	for i, id := range want {
		if ordered[i].ID != id {
			t.Fatalf("workflow %d=%s, want %s", i, ordered[i].ID, id)
		}
	}
	if defs[0].ID != "dvwa-sql-blind-status" {
		t.Fatal("caller catalog was mutated")
	}
	unaltered := prioritizeDVWABoundedCommand(defs, false)
	for i := range defs {
		if unaltered[i].ID != defs[i].ID {
			t.Fatal("non-DVWA scan order changed")
		}
	}
}

func TestPrioritizeDVWABoundedCommandRequiresExactApprovedOperator(t *testing.T) {
	for _, defs := range [][]workflow.Definition{
		{{ID: "r5-dvwa-command-bounded", Steps: []workflow.Step{{Use: "response.compare"}}}, {ID: "other"}},
		{{ID: "other"}, {ID: "impostor", Steps: []workflow.Step{{Use: "verify.dvwa_command_bounded"}}}},
	} {
		result := prioritizeDVWABoundedCommand(defs, true)
		for i := range defs {
			if result[i].ID != defs[i].ID {
				t.Fatalf("changed unapproved workflow order: %+v", result)
			}
		}
	}
}
