package scanner

import (
	"testing"

	"github.com/YOUR_USERNAME/php-assessment/internal/workflow"
)

func TestWorkflowMinimumRequestBudget(t *testing.T) {
	cases := []struct {
		name          string
		uses          []string
		active, total int
	}{
		{"header only", []string{"response.header_observe"}, 0, 0},
		{"phpinfo anonymous GET", []string{"http.request", "response.phpinfo_public"}, 1, 1},
		{"R4 multi-request", []string{"http.get", "http.parameter_replace", "http.request", "http.parameter_replace", "http.request", "http.parameter_replace", "http.request", "verify.php_deserialization_canary"}, 3, 4},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			def := workflow.Definition{}
			for _, use := range tc.uses {
				def.Steps = append(def.Steps, workflow.Step{Use: use})
			}
			a, n := workflowMinimumRequestBudget(def)
			if a != tc.active || n != tc.total {
				t.Fatalf("active=%d total=%d; want %d/%d", a, n, tc.active, tc.total)
			}
		})
	}
}

func TestWorkflowPreflightAvoidsIncompleteNetworkWorkflows(t *testing.T) {
	for _, tc := range []struct {
		name                                                                          string
		activeUsed, totalUsed, activeLimit, totalLimit, requiredActive, requiredTotal int
		want                                                                          bool
	}{
		{"two slots left for a 3-request workflow", 12, 62, 14, 142, 3, 4, false},
		{"one slot left for PHPInfo GET", 13, 63, 14, 142, 1, 1, true},
		{"active budget exactly full", 14, 64, 14, 142, 1, 1, false},
		{"HTTP total budget low", 7, 139, 14, 142, 3, 4, false},
		{"sufficient remaining capacity", 7, 60, 14, 142, 3, 4, true},
		{"unlimited total budget", 7, 60, 14, 0, 3, 4, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := workflowHasEnoughBudget(tc.activeUsed, tc.totalUsed, tc.activeLimit, tc.totalLimit, tc.requiredActive, tc.requiredTotal)
			if got != tc.want {
				t.Fatalf("got %t, want %t", got, tc.want)
			}
		})
	}
}
