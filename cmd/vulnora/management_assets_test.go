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
  filepath.FromSlash("config/r3/loopback-8080.json"),
 }
 for _,name:=range files {
  path:=filepath.Join(root,name)
  if err:=os.MkdirAll(filepath.Dir(path),0755);err!=nil {t.Fatal(err)}
  if err:=os.WriteFile(path,[]byte("{}"),0600);err!=nil {t.Fatal(err)}
 }
 if err:=os.Mkdir(filepath.Join(root,"workflows"),0755);err!=nil {t.Fatal(err)}
 for _,relative:=range []string{"workflows",filepath.FromSlash("intelligence/php-advisories.json"),filepath.FromSlash("config/r3/loopback-8080.json")} {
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

func TestDefaultR3ApprovalIsExactAuthorizedLoopbackOnly(t *testing.T) {
 root:=t.TempDir()
 p:=filepath.Join(root,filepath.FromSlash("config/r3/loopback-8080.json"))
 if err:=os.MkdirAll(filepath.Dir(p),0755);err!=nil {t.Fatal(err)}
 if err:=os.WriteFile(p,[]byte("{}"),0600);err!=nil{t.Fatal(err)}
 t.Setenv("VULNORA_DATA_DIR",root)
 good:="http://127.0.0.1:8080/"
 if got:=defaultR3ApprovalFile("",good,"path",true,true,240);got!=p{
  t.Fatalf("authorized loopback default: got %q want %q",got,p)
 }
 for _,tc:=range []struct{url,scope string;active,auth bool;budget int}{
  {good,"path",false,true,240},
  {good,"path",true,false,240},
  {good,"host",true,true,240},
  {good,"path",true,true,0},
  {"http://127.0.0.1:8081/","path",true,true,240},
  {"http://localhost:8080/","path",true,true,240},
  {"http://192.168.28.130:8080/","path",true,true,240},
  {"https://127.0.0.1:8080/","path",true,true,240},
  {"http://127.0.0.1:8080/dvwa/","path",true,true,240},
  {"http://127.0.0.1:8080/?redirect=x","path",true,true,240},
  {"http://user@127.0.0.1:8080/","path",true,true,240},
 }{
  if got:=defaultR3ApprovalFile("",tc.url,tc.scope,tc.active,tc.auth,tc.budget);got!=""{
   t.Errorf("unexpected default for %+v: %q",tc,got)
  }
 }
 custom:=filepath.Join(root,"custom.json")
 if got:=defaultR3ApprovalFile(custom,"http://example.org/","host",false,false,0);got!=custom{
  t.Fatalf("explicit custom override changed: %q",got)
 }
}

func TestDefaultR3ApprovalMissingFileDoesNotAutoAuthorize(t *testing.T){
 t.Setenv("VULNORA_DATA_DIR",t.TempDir())
 if got:=defaultR3ApprovalFile("","http://127.0.0.1:8080/","path",true,true,240);got!=""{
  t.Fatalf("missing approval file unexpectedly enabled: %q",got)
 }
}

func TestAdvisoryWritePathFallsBackToOverlayWhenSourceReadOnly(t *testing.T) {
	// Force the per-user overlay to a known, writable temp location.
	appData := t.TempDir()
	t.Setenv("LOCALAPPDATA", appData)
	wantOverlay := filepath.Join(appData, "Vulnora", "intelligence", "php-advisories.json")
	if got := advisoryOverlayPath(); got != wantOverlay {
		t.Fatalf("overlay path: got %q want %q", got, wantOverlay)
	}

	// A writable source directory writes in place.
	writable := t.TempDir()
	inPlace := filepath.Join(writable, "php-advisories.json")
	if got := advisoryWritePath(inPlace); got != inPlace {
		t.Fatalf("writable source should write in place: got %q want %q", got, inPlace)
	}

	// A read-only source directory falls back to the overlay.
	roDir := filepath.Join(t.TempDir(), "readonly")
	if err := os.MkdirAll(roDir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(roDir, 0o755) })
	if !dirWritable(writable) {
		t.Fatal("expected writable temp dir to report writable")
	}
	if dirWritable(roDir) {
		t.Skip("filesystem ignores directory write permissions (e.g. running as root); cannot exercise fallback")
	}
	roSource := filepath.Join(roDir, "php-advisories.json")
	if got := advisoryWritePath(roSource); got != wantOverlay {
		t.Fatalf("read-only source should fall back to overlay: got %q want %q", got, wantOverlay)
	}
}

func TestAdvisoryReadPathPrefersExistingOverlay(t *testing.T) {
	appData := t.TempDir()
	t.Setenv("LOCALAPPDATA", appData)
	// No overlay yet: falls through to installed-asset resolution (not the overlay).
	if got := advisoryReadPath(); got == advisoryOverlayPath() {
		t.Fatal("read path resolved to a non-existent overlay")
	}
	// Create the overlay: it now wins.
	overlay := advisoryOverlayPath()
	if err := os.MkdirAll(filepath.Dir(overlay), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(overlay, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := advisoryReadPath(); got != overlay {
		t.Fatalf("existing overlay should win: got %q want %q", got, overlay)
	}
}
