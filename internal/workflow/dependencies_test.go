package workflow

import "testing"

func TestDependencyOrderingAndCycleDetection(t *testing.T) {
	defs := []Definition{{ID: "a-consumer", Requires: "controlled_file_read"}, {ID: "z-producer", Provides: "controlled_file_read"}}
	ordered, err := OrderDependencies(defs)
	if err != nil || ordered[0].ID != "z-producer" {
		t.Fatalf("unexpected order: %+v %v", ordered, err)
	}
	if _, err = OrderDependencies([]Definition{{ID: "a", Requires: "c2", Provides: "c1"}, {ID: "b", Requires: "c1", Provides: "c2"}}); err == nil {
		t.Fatal("cycle accepted")
	}
	if _, err = OrderDependencies([]Definition{{ID: "a", Provides: "same"}, {ID: "b", Provides: "same"}}); err == nil {
		t.Fatal("ambiguous provider accepted")
	}
}
