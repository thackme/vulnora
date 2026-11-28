package scanner

import "github.com/YOUR_USERNAME/php-assessment/internal/workflow"

// workflowMinimumRequestBudget is a conservative preflight for ordinary
// declarative HTTP workflows. Even a GET http.request requires a free active
// slot because requestFetch rejects calls once that ceiling is exhausted.
// Cached http.get baselines are allowed but counted conservatively here so a
// partially executed workflow cannot turn request-budget exhaustion into an
// unrelated scanner error.
func workflowMinimumRequestBudget(def workflow.Definition) (active, total int) {
	for _, step := range def.Steps {
		switch step.Use {
		case "http.request":
			active++
			total++
		case "http.get":
			total++
		}
	}
	return active, total
}

func workflowHasEnoughBudget(activeUsed, totalUsed, activeLimit, totalLimit, requiredActive, requiredTotal int) bool {
	if requiredActive > activeLimit-activeUsed {
		return false
	}
	return totalLimit == 0 || requiredTotal <= totalLimit-totalUsed
}
