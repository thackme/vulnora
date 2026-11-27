package workflow

import (
	"errors"
	"fmt"
	"sort"
)

// OrderDependencies sorts producers before consumers and rejects cycles.
// Requirements with no producer are allowed but will be skipped at runtime.
// This is intentionally planning only: it does not automatically run exploits.
func OrderDependencies(defs []Definition) ([]Definition, error) {
	owners := make(map[string]string)
	for _, def := range defs {
		if def.Provides == "" {
			continue
		}
		if first, exists := owners[def.Provides]; exists {
			return nil, fmt.Errorf("ambiguous capability %q: provided by %s and %s", def.Provides, first, def.ID)
		}
		owners[def.Provides] = def.ID
	}
	byID := make(map[string]Definition, len(defs))
	indegree := make(map[string]int, len(defs))
	dependents := make(map[string][]string)
	for _, def := range defs {
		byID[def.ID] = def
		indegree[def.ID] = 0
	}
	for _, def := range defs {
		if provider, found := owners[def.Requires]; found {
			if provider == def.ID {
				return nil, fmt.Errorf("workflow %q depends on its own capability", def.ID)
			}
			indegree[def.ID]++
			dependents[provider] = append(dependents[provider], def.ID)
		}
	}
	ready := []string{}
	for id, n := range indegree {
		if n == 0 {
			ready = append(ready, id)
		}
	}
	sort.Strings(ready)
	ordered := make([]Definition, 0, len(defs))
	for len(ready) > 0 {
		id := ready[0]
		ready = ready[1:]
		ordered = append(ordered, byID[id])
		for _, child := range dependents[id] {
			indegree[child]--
			if indegree[child] == 0 {
				ready = append(ready, child)
			}
		}
		sort.Strings(ready)
	}
	if len(ordered) != len(defs) {
		return nil, errors.New("workflow capability dependency cycle detected")
	}
	return ordered, nil
}
