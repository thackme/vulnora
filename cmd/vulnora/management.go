package main

import (
 "encoding/json"
 "errors"
 "flag"
 "fmt"
 "net/url"
 "os"
 "os/exec"
 "path/filepath"
 "runtime"
 "strconv"
 "strings"

 "github.com/thackme/vulnora/internal/advisory"
)

// Set at build time with -ldflags "-X main.buildVersion=v1.0.0 -X main.buildCommit=<sha>".
// The installed manifest is used for source-built development installations.
var buildVersion = "dev"
var buildCommit = "unknown"

type installManifest struct {
 Version string `json:"version"`
 Commit string `json:"commit"`
 Branch string `json:"branch"`
 Mode string `json:"mode"`
 PackageManager string `json:"package_manager,omitempty"`
}

func installationRoot() string {
 exe,err:=os.Executable(); if err!=nil {return ""}
 return filepath.Dir(exe)
}
func installedManifest() (installManifest,error) {
 b,err:=os.ReadFile(filepath.Join(installationRoot(),"manifest.json"))
 if err!=nil{return installManifest{},err}
 var m installManifest
 err=json.Unmarshal([]byte(strings.TrimPrefix(string(b),"\ufeff")),&m)
 return m,err
}
func installedAsset(name string) string {
 // Explicit command-line paths are handled by callers. VULNORA_DATA_DIR
 // allows externally managed definitions without modifying installed assets.
 if dir:=strings.TrimSpace(os.Getenv("VULNORA_DATA_DIR"));dir!="" {
  if filepath.IsAbs(dir) {
   p:=filepath.Join(dir,name)
   if _,err:=os.Stat(p);err==nil{return p}
  }
 }
 root:=installationRoot()
 // Installed resources must win over coincidentally named folders in the
 // current working directory (including folders in scan targets/projects).
 if root!="" {
  if _,err:=os.Stat(filepath.Join(root,"manifest.json"));err==nil {
   p:=filepath.Join(root,name)
   if _,err:=os.Stat(p);err==nil{return p}
   return p // expose a clear missing-installed-asset error
  }
 }
 // Source checkout development behavior is intentionally unchanged.
 if _,err:=os.Stat(name);err==nil{return name}
 if root!="" {p:=filepath.Join(root,name);if _,err:=os.Stat(p);err==nil{return p}}
 return name
}

// userDataRoot returns a per-user writable base directory for Vulnora state
// (refreshed advisory overlays, reports). Program Files installs are read-only
// for ordinary users, so mutable state must live under the user profile.
func userDataRoot() string {
 if local:=strings.TrimSpace(os.Getenv("LOCALAPPDATA"));local!="" {return filepath.Join(local,"Vulnora")}
 if dir,err:=os.UserConfigDir();err==nil && dir!="" {return filepath.Join(dir,"Vulnora")}
 if dir,err:=os.UserCacheDir();err==nil && dir!="" {return filepath.Join(dir,"Vulnora")}
 return ""
}

// advisoryOverlayPath is the per-user writable copy of the PHP advisory
// database. A successful refresh writes here when the installed catalog is
// read-only; scans then prefer this copy so refreshes take effect.
func advisoryOverlayPath() string {
 root:=userDataRoot()
 if root==""{return ""}
 return filepath.Join(root,"intelligence","php-advisories.json")
}

// advisoryReadPath resolves the advisory database to read. An existing
// user-refreshed overlay wins so that a prior refresh is honored; otherwise the
// installed/bundled catalog (or a VULNORA_DATA_DIR override) is used.
func advisoryReadPath() string {
 if overlay:=advisoryOverlayPath();overlay!="" {
  if _,err:=os.Stat(overlay);err==nil{
   // A refresh only updates NVD data, so pull in curated advisories from a
   // newer installed catalog. Best effort: a failure keeps the old overlay.
   shipped:=installedAsset(filepath.FromSlash("intelligence/php-advisories.json"))
   if shipped!=overlay {_,_=advisory.SyncCuratedOverlay(overlay,shipped)}
   return overlay
  }
 }
 return installedAsset(filepath.FromSlash("intelligence/php-advisories.json"))
}

// advisoryWritePath chooses where a refresh should write. It writes in place
// when the resolved directory is writable; otherwise it falls back to the
// per-user overlay so read-only Program Files installs can still refresh.
func advisoryWritePath(readPath string) string {
 if readPath!="" && dirWritable(filepath.Dir(readPath)) {return readPath}
 if overlay:=advisoryOverlayPath();overlay!="" {return overlay}
 return readPath
}

// dirWritable reports whether a file can be created in dir. A missing dir that
// can be created counts as writable so the overlay can be provisioned.
func dirWritable(dir string) bool {
 if dir==""{return false}
 if _,err:=os.Stat(dir);err!=nil {
  if os.IsNotExist(err) {
   if mkErr:=os.MkdirAll(dir,0o755);mkErr!=nil{return false}
  } else {
   return false
  }
 }
 f,err:=os.CreateTemp(dir,".vulnora-wtest-*")
 if err!=nil{return false}
 name:=f.Name()
 f.Close()
 os.Remove(name)
 return true
}
// resolvePackagedScanPath preserves explicit existing/absolute paths. Only
// conventional paths to bundled non-secret resources can fall back to the
// installation root when invoked from an unrelated working directory.
// This does not make a sample approval automatic: callers must still pass
// -r3-control-file explicitly, and scanner authorization remains mandatory.
func resolvePackagedScanPath(raw string) string {
 return resolvePackagedScanPathAt(raw, installationRoot())
}

func resolvePackagedScanPathAt(raw, root string) string {
 if raw=="" || filepath.IsAbs(raw) {return raw}
 if _,err:=os.Stat(raw);err==nil {return raw}
 clean:=filepath.Clean(raw)
 normalized:=filepath.ToSlash(clean)
 allowed:=false
 switch normalized {
 case "workflows", "checks", "rules", "profiles",
      "intelligence/php-advisories.json", "config/r3/loopback-8080.json":
  allowed=true
 }
 if !allowed || root=="" {return raw}
 // Only use package files with an installed manifest, rather than guessing
 // an adjacent directory in a source build or user-controlled environment.
 if _,err:=os.Stat(filepath.Join(root,"manifest.json"));err!=nil {return raw}
 p:=filepath.Join(root,clean)
 if _,err:=os.Stat(p);err!=nil {return raw}
 fmt.Fprintf(os.Stderr,"[Vulnora] Using installed resource: %s (instead of %s)\n",p,raw)
 return p
}

// defaultR3ApprovalFile opts into a bundled approval only for the exact
// authorized loopback fixture. Possession of a config file never authorizes
// uploads to arbitrary hosts; all R3 form, scope and budget checks still run
// inside the scanner. Explicit custom approval files always take precedence.
func defaultR3ApprovalFile(explicit, target, scope string, active, authorized bool, budget int) string {
 if explicit!="" {return explicit}
 if !active || !authorized || scope!="path" || budget<=0 {return ""}
 u,err:=url.Parse(target)
 if err!=nil || u.Scheme!="http" || u.Host!="127.0.0.1:8080" ||
    (u.Path!="" && u.Path!="/") || u.RawQuery!="" || u.Fragment!="" || u.User!=nil {
  return ""
 }
 path:=installedAsset(filepath.FromSlash("config/r3/loopback-8080.json"))
 info,err:=os.Stat(path)
 if err!=nil || !info.Mode().IsRegular() {return ""}
 fmt.Fprintf(os.Stderr,"[Vulnora] Using installed exact-loopback R3 approval: %s\n",path)
 return path
}

func managementVersion() {
 m,_:=installedManifest()
 version,commit:=buildVersion,buildCommit
 if version=="dev" && m.Version!="" {version=m.Version}
 if commit=="unknown" && m.Commit!="" {commit=m.Commit}
 fmt.Printf("Vulnora %s\nPlatform: %s/%s\nCommit: %s\nInstallation: %s\n",version,runtime.GOOS,runtime.GOARCH,commit,installationRoot())
}
func dependencyStatus(name string) bool {
 path,err:=exec.LookPath(name)
 if err!=nil {fmt.Printf("[MISSING] %s\n",name);return false}
 fmt.Printf("[OK] %-10s %s\n",name,path);return true
}
func managementDoctor(full bool) error {
 missing:=false
 for _,folder:=range []string{"workflows","intelligence","checks","rules","profiles"} {
  p:=installedAsset(folder)
  fi,err:=os.Stat(p)
  if err!=nil||!fi.IsDir(){fmt.Printf("[MISSING] assets/%s\n",folder);missing=true
  } else {fmt.Printf("[OK] assets/%s (%s)\n",folder,p)}
 }
 for _,name:=range []string{"workflows/r6-bounded-sqlite-lab.json","intelligence/php-advisories.json"} {
  p:=installedAsset(filepath.FromSlash(name))
  if _,err:=os.Stat(p);err!=nil {fmt.Printf("[MISSING] %s\n",name);missing=true}
 }
 if full {
  for _,name:=range []string{"git","go","node","npm","npx","python","php"} {
   if name=="python" && runtime.GOOS!="windows" {name="python3"}
   if name=="python" && runtime.GOOS=="windows" {
    if _,err:=exec.LookPath("py");err==nil {fmt.Println("[OK] Python launcher py");continue}
   }
   if name=="php" && runtime.GOOS=="windows" {
    if php:=os.Getenv("PHP_EXE");php!="" {
      if info,err:=os.Stat(php);err==nil && !info.IsDir() {
        fmt.Println("[OK] PHP_EXE:",php);continue
      }
    }
    if info,err:=os.Stat("C:\\php\\php.exe");err==nil && !info.IsDir() {
      fmt.Println("[OK] PHP at C:\\php\\php.exe");continue
    }
   }
   if !dependencyStatus(name){missing=true}
  }
  nodeVersion, nodeErr := exec.Command("node","-p","process.versions.node.split('.')[0]").Output()
  major, parseErr := strconv.Atoi(strings.TrimSpace(string(nodeVersion)))
  if nodeErr!=nil || parseErr!=nil || major<22 {
   fmt.Printf("[INCOMPATIBLE] Node.js 22+ is required by Playwright (detected: %s)\n",strings.TrimSpace(string(nodeVersion)))
   missing=true
  }
  browserHome:=filepath.Join(installationRoot(),"source")
  if home:=strings.TrimSpace(os.Getenv("VULNORA_BROWSER_HOME"));filepath.IsAbs(home) {
   browserHome=home
  }else if runtime.GOOS=="windows" {
   if pd:=os.Getenv("ProgramData");pd!="" {
    path:=filepath.Join(pd,"Vulnora","browser")
    if _,err:=os.Stat(filepath.Join(path,"node_modules","playwright"));err==nil {browserHome=path}
   }
  }else if runtime.GOOS=="linux" {
   browserHome="/var/lib/vulnora/browser"
  }
  if _,err:=os.Stat(filepath.Join(browserHome,"node_modules","playwright","cli.js"));err!=nil {
   fmt.Println("[MISSING] Playwright CLI at",browserHome);missing=true
  }else{
   browser:=exec.Command("node","-e","const p=require('playwright'); const fs=require('fs'); process.exit(fs.existsSync(p.chromium.executablePath())?0:1)")
   browser.Dir=browserHome
   if runtime.GOOS=="linux" && os.Getenv("PLAYWRIGHT_BROWSERS_PATH")=="" {
    browser.Env=append(os.Environ(),"PLAYWRIGHT_BROWSERS_PATH=/var/lib/vulnora/ms-playwright")
   }
   if err:=browser.Run();err!=nil {fmt.Println("[MISSING] Playwright-managed Chromium executable");missing=true
   }else{fmt.Println("[OK] Playwright-managed Chromium executable")}
  }
  if runtime.GOOS=="linux" {
   if output,err:=exec.Command("php","-m").Output();err!=nil || !strings.Contains(strings.ToLower(string(output)),"pdo_sqlite") {
    fmt.Println("[MISSING] PHP PDO SQLite extension (APT: php-sqlite3 | DNF: php-pdo)")
    missing=true
   }
  }
 }
 if missing {
  if runtime.GOOS=="linux" {
   fmt.Println("[REPAIR] System tools (Debian/Kali/Ubuntu): sudo apt install git golang-go nodejs npm python3 php-cli php-sqlite3")
   fmt.Println("[REPAIR] System tools (Fedora/RHEL): sudo dnf install git golang nodejs npm python3 php-cli php-pdo")
   fmt.Println("[REPAIR] Playwright/Chromium: reinstall the verified Vulnora package after fixing network access, Node.js 22+, and system library dependencies.")
   fmt.Println("[INFO] doctor -full only inspects dependencies; it does not install packages.")
  }
  return errors.New("installation verification failed; review missing dependencies above")
 }
 return nil
}

func sourceCheckout() (string,error) {
 root:=installationRoot()
 p:=filepath.Join(root,"source")
 if _,err:=os.Stat(filepath.Join(p,".git"));err!=nil{
  return "",errors.New("no managed source checkout: install with install.ps1 or install.sh first")
 }
 return p,nil
}
func localSourceCommit(src string) (string,error) {
 out,err:=exec.Command("git","-C",src,"rev-parse","HEAD").Output()
 return strings.TrimSpace(string(out)),err
}
func remoteSourceCommit(src string) (string,error) {
 cmd:=exec.Command("git","-C",src,"ls-remote","origin","refs/heads/main")
 out,err:=cmd.Output()
 if err!=nil{return "",fmt.Errorf("could not check GitHub origin/main (network or authentication): %w",err)}
 fields:=strings.Fields(string(out))
 if len(fields)<2 || fields[1]!="refs/heads/main" {return "",errors.New("GitHub origin/main not available")}
 return fields[0],nil
}
func nativePackageHint() string {
 m,err:=installedManifest()
 if err!=nil || m.PackageManager=="" {return ""}
 switch m.PackageManager {
 case "msi": return "This installation is owned by Windows Installer. Upgrade using a newer Vulnora MSI in Installed Apps; do not replace package files manually."
 case "native": return "This installation is owned by the Linux package manager. Upgrade only through the verified package-manager update workflow."
 default: return "This installation is package-managed; use its package manager to check for and install upgrades."
 }
}
func managementMSIUpdate(action string, yes bool) error {
 if runtime.GOOS!="windows" {return errors.New("MSI upgrades require Windows")}
 script:=filepath.Join(installationRoot(),"update-msi.ps1")
 if _,err:=os.Stat(script);err!=nil {
  return fmt.Errorf("native updater is not installed (upgrade to a newer Vulnora MSI first): %w",err)
 }
 ps,err:=exec.LookPath("powershell.exe")
 if err!=nil{return fmt.Errorf("PowerShell is required for signed MSI updates: %w",err)}
 args:=[]string{"-NoProfile","-ExecutionPolicy","Bypass","-File",script,"-Action",action}
 if action=="Update" {
  args=append(args,"-WaitForPid",strconv.Itoa(os.Getpid()))
  if yes {args=append(args,"-Yes")}
 }
 cmd:=exec.Command(ps,args...)
 cmd.Stdout=os.Stdout
 cmd.Stderr=os.Stderr
 cmd.Stdin=os.Stdin
 return cmd.Run()
}
func managementLinuxAction(action string, prerelease,yes bool) error {
 if runtime.GOOS!="linux" {return errors.New("Linux package upgrades require Linux")}
 script:=filepath.Join(installationRoot(),"update-linux.py")
 if _,err:=os.Stat(script);err!=nil{return fmt.Errorf("Linux release updater not installed; manually install an official release package first: %w",err)}
 python,err:=exec.LookPath("python3");if err!=nil{return err}
 args:=[]string{script,action}
 if prerelease {args=append(args,"--prerelease")}
 if yes {args=append(args,"--yes")}
 cmd:=exec.Command(python,args...)
 cmd.Stdin=os.Stdin;cmd.Stdout=os.Stdout;cmd.Stderr=os.Stderr
 return cmd.Run()
}
func managementCheckUpdate(prerelease bool) (bool,error) {
 if m,err:=installedManifest();err==nil && m.PackageManager=="native" {return false,managementLinuxAction("check",prerelease,false)}
 if prerelease {return false,errors.New("-prerelease is supported for Linux native packages")}

 if m,err:=installedManifest();err==nil && m.PackageManager=="msi" {
  return false,managementMSIUpdate("Check",false)
 }
 if hint:=nativePackageHint();hint!="" {fmt.Println(hint);return false,nil}
 src,err:=sourceCheckout();if err!=nil{return false,err}
 local,err:=localSourceCommit(src);if err!=nil{return false,err}
 if manifest,err:=installedManifest();err==nil && manifest.Commit!="" {local=manifest.Commit}
 remote,err:=remoteSourceCommit(src);if err!=nil{return false,err}
 fmt.Printf("Installed source: %.12s\nGitHub main:      %.12s\n",local,remote)
 if local==remote {fmt.Println("Vulnora is current with origin/main.");return false,nil}
 fmt.Println("New source changes are available. Run: vulnora update")
 fmt.Println("Note: main is a development branch; updates are not equivalent to a tagged release.")
 return true,nil
}
func managementUpdate(yes,prerelease bool) error {
 if m,err:=installedManifest();err==nil && m.PackageManager=="native" {return managementLinuxAction("update",prerelease,yes)}
 if prerelease {return errors.New("-prerelease is supported for Linux native packages")}

 if m,err:=installedManifest();err==nil && m.PackageManager=="msi" {
  return managementMSIUpdate("Update",yes)
 }
 if hint:=nativePackageHint();hint!="" {return errors.New(hint)}
 if yes {return errors.New("-yes is only supported for verified native MSI updates")}
 if _,err:=managementCheckUpdate(false);err!=nil{return err}
 root:=installationRoot()
 var cmd *exec.Cmd
 if runtime.GOOS=="windows" {
  ps,err:=exec.LookPath("powershell.exe");if err!=nil{return err}
  cmd=exec.Command(ps,"-NoProfile","-ExecutionPolicy","Bypass","-File",filepath.Join(root,"install.ps1"),"-Mode","Full","-Update","-InstallDir",root,"-WaitForPid",strconv.Itoa(os.Getpid()))
 }else{
  arguments:=[]string{filepath.Join(root,"install.sh"),"--mode","full","--update","--install-dir",root}
  if filepath.Clean(root)=="/opt/vulnora" {arguments=append(arguments,"--system")}
  cmd=exec.Command("sh",arguments...)
 }
 cmd.Stdin=os.Stdin;cmd.Stdout=os.Stdout;cmd.Stderr=os.Stderr
 return cmd.Run()
}
func managementCommand(command string,args []string) error {
 fs:=flag.NewFlagSet(command,flag.ContinueOnError)
 full:=fs.Bool("full",false,"also validate the complete developer/test toolchain")
 yes:=fs.Bool("yes",false,"approve a verified native package upgrade")
 prerelease:=fs.Bool("prerelease",false,"opt in to GitHub release candidates on Linux")
 if command!="doctor" && command!="update" && command!="check-update" && len(args)>0{return fmt.Errorf("%s does not accept arguments",command)}
 if command=="doctor" || command=="update" || command=="check-update" {
  if err:=fs.Parse(args);err!=nil{return err}
  if len(fs.Args())>0 {return fmt.Errorf("unexpected arguments: %s",strings.Join(fs.Args()," "))}
  if command!="update" && *yes {return errors.New("-yes is only supported for updates")}
  if command!="update" && command!="check-update" && *prerelease {return errors.New("-prerelease is only supported for update checks")}
 }
 switch command {
 case "version":managementVersion();return nil
 case "doctor":return managementDoctor(*full)
 case "check-update":_,err:=managementCheckUpdate(*prerelease);return err
 case "update":return managementUpdate(*yes,*prerelease)
 }
 return errors.New("unknown management command")
}

// Checks use the authenticated Git origin of the managed checkout. Source-branch
// revisions are not signed/tagged releases; no unverified binary is downloaded.
