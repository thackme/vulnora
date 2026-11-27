package workflow

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestP366RejectSymlinkedCatalogDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows symlink creation may require privileges")
	}
	root := t.TempDir()
	target := t.TempDir()
	if err := os.WriteFile(filepath.Join(target, "hidden.json"), []byte(`{"id":"hidden"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(root, "installed")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	_, err := Load(root, DefaultRegistry())
	if err == nil || !strings.Contains(err.Error(), "symlinked catalog entry") {
		t.Fatalf("symlinked subtree silently excluded: %v", err)
	}
}

func TestP366RejectSymlinkedCatalogDefinition(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows symlink creation may require privileges")
	}
	root := t.TempDir()
	target := filepath.Join(t.TempDir(), "outside.json")
	if err := os.WriteFile(target, []byte(`{"id":"outside"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(root, "linked.json")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	_, err := Load(root, DefaultRegistry())
	if err == nil || !strings.Contains(err.Error(), "symlinked catalog entry") {
		t.Fatalf("symlinked workflow imported: %v", err)
	}
}
