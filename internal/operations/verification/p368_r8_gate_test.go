package verification

import (
	"context"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"testing"
)

func TestP368R8RegistryOperationCannotInitiateLifecycle(t *testing.T) {
	registry := contract.Registry{}
	Register(registry)
	got, err := registry["verify.r8_lifecycle_fixture"](contract.Step{}, nil, nil, context.Background())
	if err != nil || got != false {
		t.Fatalf("R8 unapproved generic operation must be false, got=%v err=%v", got, err)
	}
}
