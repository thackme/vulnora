package workflow

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestV038ApprovedAndRestrictedChainWorkflows(t *testing.T) {
	reg := DefaultRegistry()
	dirs := []string{"php-cross-chain", "php-cross-chain-secure-read", "php-cross-chain-secure-sql"}
	for _, dir := range dirs {
		b, err := os.ReadFile(filepath.Join("../../examples", dir, "chain.json"))
		if err != nil {
			t.Fatal(err)
		}
		var d Definition
		if err := json.Unmarshal(b, &d); err != nil {
			t.Fatal(err)
		}
		if err := d.Validate(reg); err != nil {
			t.Fatalf("%s: %v", dir, err)
		}
		d.Steps[1].Value = "../../etc/passwd"
		if d.Validate(reg) == nil {
			t.Fatalf("%s: arbitrary file path accepted", dir)
		}
	}
}
