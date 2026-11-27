package workflow

import (
	"os"
	"path/filepath"
	"testing"
)

func TestVulnerabilityIDYAMLJSON(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "one.yaml"), []byte("id: yaml-check\nvulnerability_id: php.configuration_exposure\nname: YAML check\nsteps:\n  - use: http.get\n    path: ./phpinfo.php\n    save_as: page\n  - use: php.info_page_detect\n    input: page\n    save_as: sig\nresult:\n  confirmed_when: sig\n  status: potential\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "two.json"), []byte(`{"id":"json-check","vulnerability_id":"php.configuration_exposure","name":"JSON check","steps":[{"use":"http.get","path":"./phpinfo.php","save_as":"page"},{"use":"php.info_page_detect","input":"page","save_as":"sig"}],"result":{"confirmed_when":"sig","status":"potential"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	defs, err := Load(dir, DefaultRegistry())
	if err != nil {
		t.Fatal(err)
	}
	if len(defs) != 2 {
		t.Fatalf("got %d workflows", len(defs))
	}
	for _, d := range defs {
		if d.VulnerabilityID != "php.configuration_exposure" {
			t.Fatalf("missing vulnerability ID %+v", d)
		}
	}
}
func TestRejectInvalidVulnerabilityID(t *testing.T) {
	d := Definition{ID: "check", Name: "Check", VulnerabilityID: "../../escape", Steps: []Step{{Use: "http.get", Path: "./", SaveAs: "page"}, {Use: "php.error_detect", Input: "page", SaveAs: "match"}}, Result: Result{ConfirmedWhen: "match", Status: "potential"}}
	if d.Validate(DefaultRegistry()) == nil {
		t.Fatal("invalid vulnerability ID accepted")
	}
}
