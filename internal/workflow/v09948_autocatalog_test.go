package workflow

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestV09948NestedYAMLAndJSONCatalog(t *testing.T) {
	dir := t.TempDir()
	for _, folder := range []string{"php/disclosure", "php/observations"} {
		if err := os.MkdirAll(filepath.Join(dir, folder), 0700); err != nil {
			t.Fatal(err)
		}
	}
	yaml := "id: nested-yaml\nname: Header check\nsteps:\n  - use: http.get\n    path: ./\n    save_as: r\n  - use: response.header_contains\n    input: r\n    header: X-Powered-By\n    value: PHP\n    save_as: matched\nresult:\n  confirmed_when: matched\n  status: potential\n"
	json := `{"id":"nested-json","name":"Body marker","steps":[{"use":"http.get","path":"./","save_as":"r"},{"use":"response.body_contains","input":"r","value":"marker","save_as":"m"}],"result":{"confirmed_when":"m","status":"potential"}}`
	if err := os.WriteFile(filepath.Join(dir, "php", "disclosure", "check.yaml"), []byte(yaml), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "php", "observations", "check.json"), []byte(json), 0600); err != nil {
		t.Fatal(err)
	}
	defs, err := Load(dir, DefaultRegistry())
	if err != nil {
		t.Fatal(err)
	}
	if len(defs) != 2 || defs[0].ID != "nested-json" || defs[1].ID != "nested-yaml" {
		t.Fatalf("unexpected automatic catalog: %+v", defs)
	}

	if err := os.WriteFile(filepath.Join(dir, "duplicate.json"), []byte(json), 0600); err != nil {
		t.Fatal(err)
	}
	_, err = Load(dir, DefaultRegistry())
	if err == nil || !strings.Contains(err.Error(), "duplicate workflow id") {
		t.Fatalf("duplicate nested ID not rejected: %v", err)
	}
}
