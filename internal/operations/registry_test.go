package operations

import "testing"

func TestDefaultRegistryOperations(t *testing.T) {
	expected := []string{
		// existing list unchanged
	}

	registry := DefaultRegistry()

	expectedSet := map[string]struct{}{}
	for _, name := range expected {
		expectedSet[name] = struct{}{}
	}

	for name := range registry {
		if _, ok := expectedSet[name]; !ok {
			t.Logf("missing operation: %s", name)
		}
	}

	if len(registry) != len(expected) {
		t.Fatalf("expected %d operations, got %d", len(expected), len(registry))
	}
}
