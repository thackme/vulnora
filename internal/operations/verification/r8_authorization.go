package verification

import (
	"context"
	"errors"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
)

// R8AuthorizationFixture is never an executable generic operator: the scanner
// alone can authorize the hard-coded disposable loopback paired control.
func R8AuthorizationFixture(_ contract.Step, _ map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	return nil, errors.New("R8 authorization fixture requires scanner-owned approval and budget")
}
