package operations

import "testing"

func TestCatalogCoversRegistryWithKnownClasses(t *testing.T) {
	cat := Catalog()
	if len(cat) != len(DefaultRegistry()) {
		t.Fatalf("catalog has %d entries, registry %d", len(cat), len(DefaultRegistry()))
	}
	valid := map[string]bool{ClassPassive: true, ClassBuild: true, ClassRequest: true, ClassActive: true}
	for _, op := range cat {
		if !valid[op.Class] {
			t.Errorf("%s has unknown class %q", op.Name, op.Class)
		}
	}
	for name := range documented {
		if DefaultRegistry()[name] == nil {
			t.Errorf("documented operator %s is not registered", name)
		}
	}
	for _, op := range cat {
		if (op.Name == "verify.sql_boolean_get" || op.Name == "auth.form_login") && op.Class != ClassActive {
			t.Errorf("%s must be active", op.Name)
		}
		if op.Name == "response.body_regex" && op.Class != ClassPassive {
			t.Errorf("matchers must be passive")
		}
	}
}
