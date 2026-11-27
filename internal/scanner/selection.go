package scanner

import (
	"fmt"
	"github.com/YOUR_USERNAME/php-assessment/internal/workflow"
	"sort"
	"strings"
)

// SelectWorkflowIDs performs exact, fail-closed selection. The supplied
// definitions are already dependency-ordered by workflow.Load.
func SelectWorkflowIDs(defs []workflow.Definition, ids []string) ([]workflow.Definition, error) {
	if len(ids) == 0 {
		return defs, nil
	}
	desired := map[string]bool{}
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			return nil, fmt.Errorf("empty workflow ID in explicit selection")
		}
		if desired[id] {
			return nil, fmt.Errorf("duplicate selected workflow ID %q", id)
		}
		desired[id] = true
	}
	result := make([]workflow.Definition, 0, len(desired))
	for _, def := range defs {
		if desired[def.ID] {
			result = append(result, def)
			delete(desired, def.ID)
		}
	}
	if len(desired) > 0 {
		missing := make([]string, 0, len(desired))
		for id := range desired {
			missing = append(missing, id)
		}
		sort.Strings(missing)
		return nil, fmt.Errorf("selected workflow IDs not found: %s", strings.Join(missing, ", "))
	}
	return result, nil
}
