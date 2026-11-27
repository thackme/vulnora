package verification

import (
	"context"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"testing"
)

func TestR8AuthorizationRegistryFailClosed(t *testing.T) {
	_, e := R8AuthorizationFixture(contract.Step{}, nil, nil, context.Background())
	if e == nil {
		t.Fatal("operator must reject standalone execution")
	}
}
