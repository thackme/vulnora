package scanner

import "github.com/YOUR_USERNAME/php-assessment/internal/workflow"

// prioritizeDVWABoundedCommand executes the already authorized, fixed-budget
// DVWA command verifier before generic active workflows compete for its slots.
// It does not add workflows, change prerequisites, grant authorization, or
// increase either HTTP request budget. Other workflow order remains stable.
func prioritizeDVWABoundedCommand(defs []workflow.Definition, allowed bool) []workflow.Definition {
	if !allowed || len(defs) < 2 {
		return defs
	}
	index := -1
	for i, def := range defs {
		if len(def.Steps) == 1 && def.Steps[0].Use == "verify.dvwa_command_bounded" && def.ID == "r5-dvwa-command-bounded" {
			index = i
			break
		}
	}
	if index < 1 { // absent or already first
		return defs
	}
	ordered := make([]workflow.Definition, 0, len(defs))
	ordered = append(ordered, defs[index])
	ordered = append(ordered, defs[:index]...)
	ordered = append(ordered, defs[index+1:]...)
	return ordered
}
