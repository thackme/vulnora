package main

import (
 "os"
 "path/filepath"
 "testing"
)

func TestInstalledAssetHonorsExternalDirectory(t *testing.T) {
 dir := t.TempDir()
 p := filepath.Join(dir, "intelligence", "php-advisories.json")
 if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil { t.Fatal(err) }
 if err := os.WriteFile(p, []byte("{}"), 0600); err != nil { t.Fatal(err) }
 t.Setenv("VULNORA_DATA_DIR", dir)
 got := installedAsset(filepath.FromSlash("intelligence/php-advisories.json"))
 if got != p { t.Fatalf("got %q, want %q", got, p) }
}

func TestInstalledAssetIgnoresRelativeExternalDirectory(t *testing.T) {
 t.Setenv("VULNORA_DATA_DIR", "relative-untrusted-directory")
 got := installedAsset("nonexistent-vulnora-test-asset")
 if got == filepath.Join("relative-untrusted-directory", "nonexistent-vulnora-test-asset") {
  t.Fatalf("relative override unexpectedly accepted: %s", got)
 }
}
