package verification

import (
	"context"
	"github.com/thackme/vulnora/internal/operations/contract"
)

// R8LifecycleFixture can only be scheduled by scanner's explicitly approved fixture branch.
// Returning false prevents generic execution from triggering state changes or findings.
func R8LifecycleFixture(_ contract.Step, _ map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	return false, nil
}
