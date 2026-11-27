package profile

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestV041ProfileDiscoveryValidation(t *testing.T) {
	tmp := t.TempDir()
	workflowDir := filepath.Join(tmp, "workflows")
	if err := os.Mkdir(workflowDir, 0755); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile("../../examples/dynamic-parameters/controlled-get-reflection.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(workflowDir, "get.yaml"), original, 0644); err != nil {
		t.Fatal(err)
	}
	m := Manifest{ID: "test", Name: "Test", AllowedHosts: []string{"127.0.0.1"}, Checks: []Check{{Directory: "workflows", WorkflowID: "dynamic-get-reflection", Mode: "active", Discovery: &Discovery{PathSuffix: "search.php", Parameter: "search"}}}}
	filename := filepath.Join(tmp, "profile.json")
	save := func() {
		b, _ := json.Marshal(m)
		if err := os.WriteFile(filename, b, 0644); err != nil {
			t.Fatal(err)
		}
	}
	save()
	p, err := Load(filename)
	if err != nil {
		t.Fatal(err)
	}
	if p.DiscoveryFilters["dynamic-get-reflection"].Parameter != "search" {
		t.Fatal("missing discovery filter")
	}
	m.Checks[0].Discovery.Parameter = ""
	save()
	if _, err = Load(filename); err == nil {
		t.Fatal("empty parameter must be rejected")
	}
	m.Checks[0].Discovery.Parameter = "search"
	m.Checks[0].Discovery.PathSuffix = "../secret"
	save()
	if _, err = Load(filename); err == nil || !strings.Contains(err.Error(), "discovery") {
		t.Fatalf("unsafe path not rejected: %v", err)
	}
}
