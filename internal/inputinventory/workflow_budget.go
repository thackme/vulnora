package inputinventory

import (
	"context"
	"fmt"
	"sync"
)

type workflowBudgetKey struct{}
type workflowNetworkBudget struct {
	mu         sync.Mutex
	limit      int
	used       int
	runtime    int
	assessment int
}

// countWorkflowRequest runs immediately before an HTTP Do call. This counts
// attempted network requests, including form revalidation, even on failures.
func countWorkflowRequest(ctx context.Context, kind string) error {
	b, ok := ctx.Value(workflowBudgetKey{}).(*workflowNetworkBudget)
	if !ok {
		return nil
	} // Single-operation calls preserve existing behavior.
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.used >= b.limit {
		return fmt.Errorf("workflow total HTTP request budget exhausted")
	}
	b.used++
	if kind == "runtime" {
		b.runtime++
	} else {
		b.assessment++
	}
	return nil
}
func (b *workflowNetworkBudget) count() int { b.mu.Lock(); defer b.mu.Unlock(); return b.used }

func (b *workflowNetworkBudget) counts() (int, int, int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.used, b.runtime, b.assessment
}
