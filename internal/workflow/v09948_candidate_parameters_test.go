package workflow

import (
	"path/filepath"
	"testing"
)

func TestV09948CandidateParameterContract(t *testing.T) {
	reg := DefaultRegistry()
	defs, err := Load(filepath.Join("..", "..", "workflows"), reg)
	if err != nil {
		t.Fatal(err)
	}
	var d Definition
	for _, candidate := range defs {
		if candidate.ID == "generic-sql-get" {
			d = candidate
			break
		}
	}
	if d.ID == "" {
		t.Fatal("missing SQL definition")
	}
	d.CandidateParameters = "reference,query"
	if err := d.Validate(reg); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"reference,reference", "../escape", "reference,*", "page,", "password\nother"} {
		d.CandidateParameters = bad
		if err := d.Validate(reg); err == nil {
			t.Fatalf("accepted invalid selector %q", bad)
		}
	}
	d.CandidateParameters = "reference"
	d.ForEach = ""
	if err := d.Validate(reg); err == nil {
		t.Fatal("accepted selector without get_parameter")
	}
}
