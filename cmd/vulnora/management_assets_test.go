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

func TestResolvePackagedScanPathRecognizedBundledResources(t *testing.T) {
 root:=t.TempDir()
 files:=[]string{
  "manifest.json",
  filepath.FromSlash("intelligence/php-advisories.json"),
  filepath.FromSlash("lab-tools/r3-approval-8080.json"),
 }
 for _,name:=range files {
  path:=filepath.Join(root,name)
  if err:=os.MkdirAll(filepath.Dir(path),0755);err!=nil {t.Fatal(err)}
  if err:=os.WriteFile(path,[]byte("{}"),0600);err!=nil {t.Fatal(err)}
 }
 if err:=os.Mkdir(filepath.Join(root,"workflows"),0755);err!=nil {t.Fatal(err)}
 for _,relative:=range []string{"workflows",filepath.FromSlash("intelligence/php-advisories.json"),filepath.FromSlash("lab-tools/r3-approval-8080.json")} {
  want:=filepath.Join(root,relative)
  if got:=resolvePackagedScanPathAt(relative,root);got!=want {
   t.Errorf("relative %q: got %q want %q",relative,got,want)
  }
 }
}

func TestResolvePackagedScanPathNeverHijacksCustomPaths(t *testing.T) {
 root:=t.TempDir()
 if err:=os.WriteFile(filepath.Join(root,"manifest.json"),[]byte("{}"),0600);err!=nil {t.Fatal(err)}
 if err:=os.Mkdir(filepath.Join(root,"workflows"),0755);err!=nil {t.Fatal(err)}
 for _,name:=range []string{
   filepath.Join("..","workflows"),
   filepath.FromSlash("custom/workflows"),
   "approved-secret.json",
   filepath.FromSlash("lab-tools/other-control-file.json"),
   filepath.Join(root,"workflows"),
 } {
  if got:=resolvePackagedScanPathAt(name,root);got!=name {
   t.Errorf("custom/absolute path changed: %q => %q",name,got)
  }
 }
 // A local resource must take precedence over any package lookup.
 p:="management_assets_test.go"
 if _,err:=os.Stat(p);err==nil {
  if got:=resolvePackagedScanPathAt(p,root);got!=p {t.Fatalf("cwd resource changed to %s",got)}
 }
}

func TestResolvePackagedScanPathDoesNotGuessWithoutManifest(t *testing.T) {
 root:=t.TempDir()
 if err:=os.Mkdir(filepath.Join(root,"workflows"),0755);err!=nil {t.Fatal(err)}
 if got:=resolvePackagedScanPathAt("workflows",root);got!="workflows" {
  t.Fatalf("unsafe source build fallback: %q",got)
 }
}
