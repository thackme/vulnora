package main

import (
 "bufio"
 "bytes"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "net"
 "net/url"
 "os"
 "os/exec"
 "path/filepath"
 "runtime"
 "sort"
 "strconv"
 "strings"
 "time"
 "github.com/thackme/vulnora/internal/scanner"
 "github.com/thackme/vulnora/internal/workflow"
)

// The interactive interface is an adapter over the existing scan command.
// The scan engine retains all scope, prerequisite, and request-budget checks.
type interactiveLimits struct { Pages int `json:"pages"`; Requests int `json:"requests"`; Active int `json:"active"`; Timeout int `json:"timeout"` }
func interactiveDefault(auth int) interactiveLimits {
 switch auth { case 2: return interactiveLimits{60,240,80,15}; case 3: return interactiveLimits{100,240,80,45}; default: return interactiveLimits{60,240,90,10} }
}
// interactiveUnlimited removes the page, total-request and active-request
// limits (0 = unlimited for each). Active modes ask for confirmation first.
func interactiveUnlimited(auth int) interactiveLimits {
 l:=interactiveDefault(auth)
 l.Pages,l.Requests,l.Active=0,0,0
 return l
}

// interactiveUnlimitedRequestCeiling is the total request budget passed to the
// engine when a menu profile asks for unlimited requests in an active scan.
// The engine's bounded lab proofs reserve their requests against a finite
// total (with a true 0 they are skipped), so the menu passes a ceiling far
// beyond anything a scan can reach instead.
const interactiveUnlimitedRequestCeiling = scanner.UnlimitedActiveBudget
func interactiveProfilesPath() (string,error) {
 dir,err:=os.UserConfigDir(); if err!=nil{return "",err}
 return filepath.Join(dir,"Vulnora","scan-profiles.json"),nil
}
func interactiveLoadProfiles() map[string]interactiveLimits {
 p,err:=interactiveProfilesPath(); if err!=nil{return map[string]interactiveLimits{}}
 b,err:=os.ReadFile(p); if err!=nil{return map[string]interactiveLimits{}}
 var saved map[string]interactiveLimits
 if json.Unmarshal(b,&saved)!=nil || saved==nil{return map[string]interactiveLimits{}}
 return saved
}
func interactiveSaveProfile(name string, limits interactiveLimits) error {
 path,err:=interactiveProfilesPath();if err!=nil{return err}
 if err=os.MkdirAll(filepath.Dir(path),0700);err!=nil{return err}
 profiles:=interactiveLoadProfiles();profiles[name]=limits
 b,err:=json.MarshalIndent(profiles,"","  ");if err!=nil{return err}
 return os.WriteFile(path,b,0600)
}
// errCLIBack signals that the user pressed Esc/0 on a wizard step and wants
// the previous step, not the main menu.
var errCLIBack = errors.New("back to previous step")

// errCLIExit unwinds every interactive menu and submenu so that pressing 0
// (or q) quits Vulnora from any depth, distinct from Esc which goes back one
// level.
var errCLIExit = errors.New("exit vulnora")

func (m *cliMenu) interactiveProfile(auth, mode int) (interactiveLimits,error) {
 for {
  choice,err:=m.menu("SCAN PROFILE",[]string{"Default","Custom","Saved profile","Unlimited (no page, request or active limit)"},false)
  if err!=nil{return interactiveLimits{},err}
  if choice==0{return interactiveLimits{},errCLIBack}
  limits:=interactiveDefault(auth)
  switch choice {
  case 3:
   profiles:=interactiveLoadProfiles(); names:=make([]string,0,len(profiles))
   for n:=range profiles {names=append(names,n)};sort.Strings(names)
   if len(names)==0{fmt.Fprintln(m.out,"No saved profiles yet. Create one with Custom.");continue}
   n,e:=m.menu("SAVED PROFILES",names,false);if e!=nil{return interactiveLimits{},e}
   if n==0{continue} // back to SCAN PROFILE
   limits=profiles[names[n-1]]
  case 4:
   limits=interactiveUnlimited(auth)
  case 2:
   if limits.Pages,err=m.askNumber("Maximum pages (0 = unlimited)",limits.Pages,0,500);err!=nil{return limits,err}
   if limits.Requests,err=m.askNumber("Maximum requests (0 = unlimited)",limits.Requests,0,5000);err!=nil{return limits,err}
   if limits.Active,err=m.askNumber("Maximum active requests (1-90, 0 = unlimited)",limits.Active,0,90);err!=nil{return limits,err}
   if limits.Timeout,err=m.askNumber("Timeout in seconds",limits.Timeout,1,180);err!=nil{return limits,err}
  }
  if err:=validateInteractiveLimits(limits);err!=nil{return limits,err}
  // Removing the active-request ceiling needs a fresh, explicit statement of
  // authority. Passive Scan sends no active requests, so it is not asked.
  if limits.Active==0 && mode!=3 {
   ok,e:=m.interactiveConfirmUnlimitedActive();if e!=nil{return limits,e}
   if !ok{continue}
  } else if choice==4 {
   fmt.Fprintln(m.out,"Unlimited profile: no page or request limit; the scan runs until the in-scope site is exhausted. Passive Scan sends no active requests.")
  }
  if choice==2 {
   save,e:=m.ask("Save this profile? (yes/no)","no");if e!=nil{return limits,e}
   if strings.EqualFold(save,"yes") {
    name,e:=m.ask("Profile name","");if e!=nil{return limits,e}
    if name==""||len(name)>64||strings.ContainsAny(name,"/\\\r\n"){return limits,errors.New("invalid profile name")}
    if e=interactiveSaveProfile(name,limits);e!=nil{return limits,e}
   }
  }
  return limits,nil
 }
}

// interactiveConfirmUnlimitedActive asks the operator to confirm authority
// before an active scan runs with no page, request or active-request limit.
func (m *cliMenu) interactiveConfirmUnlimitedActive() (bool,error) {
 fmt.Fprintln(m.out,"")
 fmt.Fprintln(m.out,"[!] Unlimited removes the page, request and active-request limits.")
 fmt.Fprintln(m.out,"    Active tests send controlled attack input with no overall ceiling (each check keeps its own small budget).")
 fmt.Fprintln(m.out,"    Only continue on a system you own or are explicitly authorized to test without limits.")
 v,err:=m.ask("Type UNLIMITED to confirm you are authorized to run an unlimited active scan of this target","")
 if err!=nil{return false,err}
 if v!="UNLIMITED"{fmt.Fprintln(m.out,"Unlimited not confirmed; choose another profile.");return false,nil}
 return true,nil
}
func interactiveLoopback(target string) bool {
 u,err:=url.Parse(target);if err!=nil{return false}
 ip:=net.ParseIP(u.Hostname());return ip!=nil&&ip.IsLoopback()
}
// interactiveAuthorize requires explicit operator confirmation before any active
// scan. A loopback fixture gets a yes/no; any other target (a real host the
// operator must own or be permitted to assess) requires a typed phrase, so
// active probing of a remote host is never a single accidental keypress.
func (m *cliMenu) interactiveAuthorize(target string) error {
 if interactiveLoopback(target) {
  ok,err:=m.ask("Active scan of a local loopback target. Confirm this is an authorized test lab. Proceed? (yes/no)","no")
  if err!=nil{return err}
  if !strings.EqualFold(ok,"yes"){fmt.Fprintln(m.out,"Scan cancelled; no requests sent.");return errCLIReturnMainMenu}
  return nil
 }
 fmt.Fprintln(m.out,"")
 fmt.Fprintln(m.out,"[!] Active scan sends requests that can change application state.")
 fmt.Fprintln(m.out,"    Only scan a system you own or are explicitly authorized to assess.")
 v,err:=m.ask("Type AUTHORIZE to confirm you are permitted to actively scan this exact target","")
 if err!=nil{return err}
 if v!="AUTHORIZE"{fmt.Fprintln(m.out,"Scan cancelled; no requests sent.");return errCLIReturnMainMenu}
 return nil
}
// The built-in credential adapter understands Mutillidae's form only.
// Hostnames and public IPs are valid over TLS; plaintext credential login
// remains limited to private or loopback IPv4 training systems.
func interactiveCredentialTarget(target string) bool {
 u,err:=url.Parse(target)
 if err!=nil||u==nil||u.User!=nil||u.Host==""||u.RawQuery!=""||u.Fragment!=""||u.EscapedPath()!="/mutillidae/" {return false}
 if u.Scheme=="https" {return true}
 if u.Scheme!="http" {return false}
 ip:=net.ParseIP(u.Hostname())
 return ip!=nil&&ip.To4()!=nil&&(ip.IsPrivate()||ip.IsLoopback())
}
func (m *cliMenu) interactiveCategories() ([]string,[]string,error) {
 defs,err:=workflow.Load(cliAssessmentWorkflowDir(),workflow.DefaultRegistry());if err!=nil{return nil,nil,err}
 groups:=map[string][]string{}
 for _,d:=range defs {
  group:=workflowCatalogCategory(d)
  tokens:=strings.ToLower(d.ID+" "+d.Name+" "+d.VulnerabilityID)
  if strings.Contains(tokens,"xss")||strings.Contains(tokens,"cross-site scripting"){group="XSS"}
  groups[group]=append(groups[group],d.ID)
 }
 labels:=map[string]string{"R1":"File Inclusion","R2":"PHP Runtime","R3":"File Upload","R4":"Deserialization","R5":"Command Injection","R6":"SQL Injection","R7":"Path Traversal","R8":"Authorization Bypass","R9":"Information Disclosure","XSS":"Cross-Site Scripting","OTHER":"Other Security Checks"}
 available:=[]string{}
 for _,c:=range []string{"R1","R2","R3","R4","R5","R6","R7","R8","R9","XSS","OTHER"} {
  if len(groups[c])==0{continue}
  available=append(available,c)
  fmt.Fprintf(m.out,"[%d] %s - %s (%d workflows)\n",len(available),c,labels[c],len(groups[c]))
 }
 if len(available)==0{return nil,nil,errors.New("no installed workflows")}
 raw,err:=m.ask("Select vulnerabilities (comma-separated numbers)","");if err!=nil{return nil,nil,err}
 categories,ids:=[]string{},[]string{};seenC,seenID:=map[string]bool{},map[string]bool{}
 for _,part:=range strings.Split(raw,","){
  n,e:=strconv.Atoi(strings.TrimSpace(part));if e!=nil||n<1||n>len(available){return nil,nil,fmt.Errorf("invalid selection: %q",part)}
  category:=available[n-1];if seenC[category]{continue};seenC[category]=true;categories=append(categories,category)
  for _,id:=range groups[category]{if !seenID[id]{seenID[id]=true;ids=append(ids,id)}}
 }
 if len(ids)==0{return nil,nil,errors.New("select at least one vulnerability")}
 sort.Strings(ids);return categories,ids,nil
}
func interactiveSelected(mode int,categories []string,cat string) bool {
 if mode==1{return true};if mode==3{return false}
 for _,c:=range categories{if c==cat{return true}}
 return false
}
func (m *cliMenu) interactiveSecret(label string) (string,error) {
 if m.keys && runtime.GOOS=="windows" {
  fmt.Fprint(m.out,label+": ")
  cmd:=exec.Command("powershell.exe","-NoProfile","-Command",`$p=Read-Host -AsSecureString; $b=[Runtime.InteropServices.Marshal]::SecureStringToBSTR($p); try {[Console]::Write([Runtime.InteropServices.Marshal]::PtrToStringBSTR($b))} finally {[Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b)}`)
  cmd.Stdin=os.Stdin;cmd.Stderr=m.out
  var b bytes.Buffer;cmd.Stdout=&b
  if err:=cmd.Run();err!=nil{return "",err};fmt.Fprintln(m.out)
  return strings.TrimSpace(b.String()),nil
 }
 if m.keys && runtime.GOOS!="windows" {
  fmt.Fprint(m.out,label+": ")
  off:=exec.Command("stty","-echo");off.Stdin=os.Stdin
  if err:=off.Run();err!=nil{return "",err}
  defer func(){on:=exec.Command("stty","echo");on.Stdin=os.Stdin;_=on.Run();fmt.Fprintln(m.out)}()
  return m.line("")
 }
 return m.ask(label,"")
}
func interactiveReportDir() (string,error) {
 if runtime.GOOS=="windows" {
  if pd:=os.Getenv("ProgramData");pd!="" {
   dir:=filepath.Join(pd,"Vulnora","Reports")
   if s,err:=os.Stat(dir);err==nil&&s.IsDir() {
    if f,err:=os.CreateTemp(dir,".vulnora-test-");err==nil {name:=f.Name();_=f.Close();_=os.Remove(name);return dir,nil}
   }
  }
  if local:=os.Getenv("LOCALAPPDATA");local!="" {return filepath.Join(local,"Vulnora","Reports"),nil}
 }
 dir,err:=os.UserConfigDir();if err!=nil{return "",err}
 return filepath.Join(dir,"Vulnora","Reports"),nil
}
func (m *cliMenu) interactiveOutput() (string,error) {
 dir,err:=interactiveReportDir();if err!=nil{return "",err}
 choice,err:=m.menu("REPORT DESTINATION",[]string{"Default","Custom"},false)
 if err!=nil{return "",err}
 if choice==0{return "",errCLIBack}
 if choice==2 {dir,err=m.ask("Report directory",dir);if err!=nil{return "",err}}
 if dir=="" {return "",errors.New("report directory required")}
 path:=filepath.Join(dir,"scan-"+time.Now().Format("20060102-150405.000000000"))
 if err=os.MkdirAll(path,0700);err!=nil{return "",err}
 return filepath.Join(path,"scan.json"),nil
}
// validateInteractiveLimits mirrors the scan command's rules: pages and
// requests accept 0 as an explicit unlimited opt-in, while the active
// request limit is 1-90 or 0 for unlimited (confirmed separately). Unlimited
// requests in an active scan are translated to interactiveUnlimitedRequestCeiling.
func validateInteractiveLimits(l interactiveLimits) error {
 if l.Pages<0||l.Requests<0||l.Timeout<1{return errors.New("invalid scan limits")}
 if l.Active<0||l.Active>90{return errors.New("invalid scan limits: active requests must be 0 (unlimited) or 1-90")}
 if l.Requests>0 && l.Active>l.Requests{return errors.New("invalid scan limits: active requests cannot exceed maximum requests")}
 return nil
}

// passiveActiveBudget clamps the active-request budget for Passive Scan (mode 3)
// to the scanner's non-active ceiling. Passive/discovery scans send no active
// requests, so a higher budget (valid only for authorized -active scans) would
// otherwise be rejected by the engine's request-budget validation.
func passiveActiveBudget(mode, active int) int {
 if mode==3 && (active==0||active>20) {return 20}
 return active
}

// interactiveBaseScanArgs builds the scan limit arguments shared by every
// menu scan mode. Pages and requests of 0 are passed through as unlimited.
func interactiveBaseScanArgs(mode int, target string, limits interactiveLimits, output string) []string {
 activeBudget:=passiveActiveBudget(mode,limits.Active)
 requests:=limits.Requests
 if requests==0 && (activeBudget==0||activeBudget>scanner.DefaultMaxActiveRequests) {requests=interactiveUnlimitedRequestCeiling}
 return []string{"scan","-u",target,"-scope","path","-max-pages",strconv.Itoa(limits.Pages),"-max-requests",strconv.Itoa(requests),"-max-active-requests",strconv.Itoa(activeBudget),"-timeout",strconv.Itoa(limits.Timeout)+"s","-output",output}
}

// interactiveCredentials collects the secrets for the chosen authentication
// method and returns the scan flags and child-process environment for them.
func (m *cliMenu) interactiveCredentials(auth int, target string, u *url.URL) ([]string,[]string,error) {
 flags:=[]string{}
 env:=[]string{}
 switch auth {
 case 2:
  session,err:=m.interactiveSecret("PHP Session ID");if err!=nil{return nil,nil,err}
  if session==""||strings.ContainsAny(session,";= \t\r\n"){return nil,nil,errors.New("invalid session ID")}
  // DVWA (the primary cookie-auth lab) gates its content behind a security-level
  // cookie; without security=low an authenticated crawl still can't reach it, so
  // the paired attribute is sent alongside the session id.
  env=append(env,"VULNORA_SESSION_COOKIE=PHPSESSID="+session+"; security=low")
  flags=append(flags,"-session-cookie-env","VULNORA_SESSION_COOKIE")
 case 3:
  user,err:=m.ask("Username","");if err!=nil{return nil,nil,err}
  pass,err:=m.interactiveSecret("Password");if err!=nil{return nil,nil,err}
  if user==""||pass==""||strings.ContainsAny(user+pass,"\r\n"){return nil,nil,errors.New("invalid credentials")}
  env=append(env,"VULNORA_MUT_USER="+user,"VULNORA_MUT_PASSWORD="+pass)
  flags=append(flags,"-mutillidae-user-env","VULNORA_MUT_USER","-mutillidae-password-env","VULNORA_MUT_PASSWORD")
  if interactiveCredentialTarget(target)&&u!=nil&&u.Scheme=="http" {flags=append(flags,"-mutillidae-security-level","0")}
 }
 return flags,env,nil
}

func (m *cliMenu) interactiveScan(mode int) error {
 categories,ids:=[]string{},[]string{}
 var err error
 if mode==2 {categories,ids,err=m.interactiveCategories();if err!=nil{return err}}
 // The wizard is a sequence of steps. Esc/0 on a menu step returns to the
 // previous step instead of abandoning the scan: Authentication -> target,
 // Scan profile -> Authentication, Report destination -> Scan profile.
 var target,output string
 var u *url.URL
 var auth int
 var limits interactiveLimits
 var flags,env []string
 for step:=0;step<4; {
  switch step {
  case 0:
   target,err=m.promptTarget();if err!=nil{return err}
   u,_=url.Parse(target)
   if mode!=3 {
    if err=m.interactiveAuthorize(target);err!=nil{return err}
   }
   step++
  case 1:
   // Authentication applies to every mode, including Passive Scan: an
   // authenticated crawl maps the attack surface behind a login (DVWA via cookie,
   // Mutillidae via credentials) while a discovery-only scan still performs no
   // assessment.
   auth,err=m.menu("AUTHENTICATION",[]string{"No Authentication","Cookie-Based","Credential-Based"},false)
   if err!=nil{return err}
   if auth==0{step--;continue}
   flags,env,err=m.interactiveCredentials(auth,target,u);if err!=nil{return err}
   step++
  case 2:
   limits,err=m.interactiveProfile(auth,mode)
   if errors.Is(err,errCLIBack){step--;continue}
   if err!=nil{return err}
   step++
  case 3:
   output,err=m.interactiveOutput()
   if errors.Is(err,errCLIBack){step--;continue}
   if err!=nil{return err}
   step++
  }
 }
 // Active-only approvals never apply to a discovery-only passive crawl.
 if mode!=3 {
  if interactiveSelected(mode,categories,"R3"){env=append(env,"VULNORA_R3_UPLOAD_APPROVED=YES")}
  if interactiveSelected(mode,categories,"R8"){env=append(env,"VULNORA_R8_AUTHZ_APPROVED=YES","VULNORA_R8_LIFECYCLE_APPROVED=YES")}
  if auth==2&&interactiveSelected(mode,categories,"XSS"){flags=append(flags,"-browser-xss")}
 }
 // Passive Scan (mode 3) sends no active requests, so its active-request
 // budget must stay within the scanner's non-active ceiling (20). The higher
 // active budgets only apply to the authorized, -active automatic scans.
 args:=interactiveBaseScanArgs(mode,target,limits,output)
 // Passive Scan (mode 3) is pure reconnaissance: crawl and map the attack
 // surface with no detection, probes or assessment. It is terminal-only — no
 // summary/Markdown/HTML report is generated or opened, because an assessment
 // report of a no-assessment scan would be misleading. Full Automatic and
 // Vulnerability-Based scans perform active, authorized confirmation and keep
 // their generated HTML evidence report.
 if mode==3 {
  args=append(args,"-discovery-only","-report=false","-open-report=false")
 } else {
  args=append(args,"-active","-authorize-lab","-open-report=true")
 }
 m.discovery=mode==3
 if mode==2{args=append(args,"-workflow-ids",strings.Join(ids,","),"-auto-probes=false")}
 args=append(args,flags...)
 // The R1 paired canary is validated against a fixed, non-secret fixture file
 // that already exists in the owned loopback lab (r1-fi-canary.txt containing
 // this exact marker). The scanner points the file parameter at that filename
 // and confirms the marker appears in the response, so both the filename and
 // the marker must match the planted fixture verbatim — they are not per-run
 // values. Only the bundled lab on 127.0.0.1:8080 ships this fixture.
 if mode!=3&&auth==1&&interactiveSelected(mode,categories,"R1")&&u.Scheme=="http"&&u.Host=="127.0.0.1:8080"&&(u.Path=="/"||u.Path==""){
  args=append(args,"-fi-canary","r1-fi-canary.txt","-fi-marker","VULNORA_R1_PAIRED_CANARY_2026_65")
 }
 categoriesLabel:=""
 if mode==2 {categoriesLabel=fmt.Sprintf("%s (%d workflows)",strings.Join(categories,", "),len(ids))}
 cliRenderScanLaunch(m.out,target,[]string{"","Full Automatic","Vulnerability-Based","Passive"}[mode],categoriesLabel,output,limits)
 return m.interactiveRun(args,env,output)
}
// Surface scanner configuration errors, not arbitrary subprocess output
// that may contain URLs, query values, credentials or response bodies.
func interactiveScanError(stderr string) string {
 for _,line:=range strings.Split(stderr,"\n") {
  line=strings.TrimSpace(line)
  if !strings.HasPrefix(line,"Error: ") {continue}
  msg:=strings.TrimPrefix(line,"Error: ")
  low:=strings.ToLower(msg)
  if strings.ContainsAny(msg,"?@")||strings.Contains(low,"cookie")||strings.Contains(low,"password")||
   strings.Contains(low,"token")||strings.Contains(low,"secret")||strings.Contains(low,"credential") {return ""}
  if len([]rune(msg))>300 {return ""}
  return cliSafeLabel(msg)
 }
 return ""
}

func (m *cliMenu) interactiveRun(args,env []string,output string) error {
 exe,err:=os.Executable();if err!=nil{return err}
 cmd:=exec.Command(exe,args...);cmd.Env=append(os.Environ(),env...);cmd.Stdin=os.Stdin
 var diagnostics bytes.Buffer
 cmd.Stdout=io.Discard;cmd.Stderr=&diagnostics
 if err=cmd.Run();err!=nil{
  fmt.Fprintln(m.out,"Scan failed; no results screen will be generated.")
  if msg:=interactiveScanError(diagnostics.String());msg!="" {
   fmt.Fprintln(m.out,"Reason:",msg)
  } else {
   fmt.Fprintln(m.out,"Scan engine exited without a safe diagnostic. Check the target and prerequisites.")
  }
  return err
 }
 report,err:=cliLoadScanSummary(output);if err!=nil{return fmt.Errorf("cannot read generated scan JSON: %w",err)}
 m.lastReport=output
 return m.scanResultsMenu(output,report)
}
func vulnoraV1Home(in io.Reader,out io.Writer,interactive bool,dispatch func([]string)error) error {
 if !interactive {cliHelp(out);return nil}
 m:=cliMenu{reader:bufio.NewReader(in),out:out,dispatch:dispatch,banner:cliBanners[cliBannerIndex()],wordmark:cliLogo,cfg:cliDefaults()}
 m.keys=in==os.Stdin&&out==os.Stdout&&cliTTY()
 // On a real terminal, play the wordmark intro animation once at launch.
 // Scripts, pipes and tests (m.keys false) see no animation.
 if m.keys {cliAnimateWordmark(out)}
 for {
  n,err:=m.menu("VULNORA — MAIN MENU",[]string{"Full Automatic Scan","Vulnerability-Based Scan","Passive Scan","Reports","Workflow Library","Doctor / Update"},true)
  if errors.Is(err,errCLIExit){return nil}
  if err==io.EOF||n==0{return nil};if err!=nil{return err}
  switch n{
  case 1,2,3:err=m.interactiveScan(n)
  case 4:err=m.reports()
  case 5:err=m.workflows()
  case 6:err=m.management()
  }
  if errors.Is(err,errCLIExit){return nil}
  if err==io.EOF{return nil}
  if errors.Is(err,errCLIReturnMainMenu){continue}
  if err!=nil{fmt.Fprintf(m.out,"Operation: %v\n",err)}
 }
}
