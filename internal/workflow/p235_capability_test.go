package workflow

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestP235SQLPOSTCapabilityIndependentOfID(t *testing.T) {
	registry := DefaultRegistry()

	definitions, err := Load("../../workflows", registry)
	if err != nil {
		t.Fatalf("load installed workflows: %v", err)
	}

	var original *Definition
	for i := range definitions {
		if definitions[i].ID == "generic-sql-post" {
			original = &definitions[i]
			break
		}
	}
	if original == nil {
		t.Fatal("generic-sql-post definition not found")
	}

	renamed := *original
	renamed.ID = "p235-independent-sql-post"

	if !renamed.IsBoundedSQLPOST() {
		t.Fatal("renamed workflow did not retain SQL POST capability")
	}

	if err := renamed.Validate(registry); err != nil {
		t.Fatalf("valid renamed workflow rejected: %v", err)
	}

	// Verify discovery through the normal JSON workflow loader.
	directory := t.TempDir()

	data, err := json.Marshal(renamed)
	if err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(
		filepath.Join(directory, "independent-sql-post.json"),
		data,
		0600,
	); err != nil {
		t.Fatal(err)
	}

	loaded, err := Load(directory, registry)
	if err != nil {
		t.Fatalf("automatic workflow loading failed: %v", err)
	}

	if len(loaded) != 1 ||
		loaded[0].ID != "p235-independent-sql-post" {
		t.Fatalf("unexpected automatically loaded workflows: %+v", loaded)
	}

	// An invalid operator binding must still fail closed.
	invalid := renamed
	invalid.Steps = append([]Step(nil), renamed.Steps...)
	invalid.Steps[1].Parameter = "unapproved_parameter"

	if err := invalid.Validate(registry); err == nil {
		t.Fatal("unsafe SQL POST definition was accepted")
	}
}
