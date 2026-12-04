package main

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestScopedPHPLab(t *testing.T) {
	if _, err := exec.LookPath("php"); err != nil {
		t.Skip("PHP CLI unavailable")
	}
	fixture := filepath.Join("..", "..", "internal", "testfixtures", "assessment-lab", "r2")
	out := filepath.Join(t.TempDir(), "r2.json")
	if err := run(context.Background(), "php", fixture, out); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var r Report
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	if r.Decision != "passed_scoped" || len(r.Checks) != 10 || r.Requests != 4 {
		t.Fatalf("unexpected fixture report %+v", r)
	}
	if !strings.Contains(strings.Join(r.Limitations, " "), "not PHP-CGI") {
		t.Fatal("missing CGI limitation")
	}
}
func TestMissingFixtureFailsClosed(t *testing.T) {
	if err := run(context.Background(), "php", filepath.Join(t.TempDir(), "missing"), "out"); err == nil {
		t.Fatal("expected failure")
	}
}
