package main

import (
    "fmt"
    "net"
    "net/url"
    "os"
    "path/filepath"
    "strconv"
    "strings"
    "time"

    "github.com/thackme/vulnora/internal/workflow"
)

// Guided scans assemble flags for the existing scan engine. They do not
// change workflow selection, authorization policy or evidence classification.
type guidedProfile int

const (
    guidedGeneric guidedProfile = iota + 1
    guidedDVWA
    guidedMutillidae
    guidedLab
)

type guidedApproval struct {
    key string
    value string
}

// cliWithApprovalEnv is scoped to one child command; no override is persisted
// in the parent shell. The restored values remain private and are never logged.
func cliWithApprovalEnv(approvals []guidedApproval, run func() error) error {
    type prior struct { key, value string; existed bool }
    originals := make([]prior, 0, len(approvals))
    for _, a := range approvals {
        value, existed := os.LookupEnv(a.key)
        originals = append(originals, prior{a.key,value,existed})
        if err := os.Setenv(a.key,a.value); err != nil {
            for i:=len(originals)-1;i>=0;i-- {
                p:=originals[i]
                if p.existed { _=os.Setenv(p.key,p.value) } else { _=os.Unsetenv(p.key) }
            }
            return err
        }
    }
    defer func() {
        for i:=len(originals)-1;i>=0;i-- {
            p:=originals[i]
            if p.existed { _=os.Setenv(p.key,p.value) } else { _=os.Unsetenv(p.key) }
        }
    }()
    return run()
}

func cliConfiguredEnv(name string) error {
    if !cliEnvName(name) || strings.ToUpper(name)!=name {
        return fmt.Errorf("enter an uppercase environment-variable name (A-Z, 0-9 and underscore)")
    }
    value, exists := os.LookupEnv(name)
    if !exists || strings.TrimSpace(value)=="" || strings.ContainsAny(value,"\r\n") {
        return fmt.Errorf("credential environment variable is missing or invalid; set it in the terminal before launching Vulnora")
    }
    return nil
}

func (m *cliMenu) guidedEnv(prompt, fallback string) (string,error) {
    v,err:=m.ask(prompt,fallback)
    if err!=nil {return "",err}
    if err=cliConfiguredEnv(v);err!=nil{return "",err}
    return v,nil
}

func (m *cliMenu) guidedApprove(label, exact string) (bool,error) {
    fmt.Fprintln(m.out,"")
    fmt.Fprintln(m.out,"[!] "+label)
    v,err:=m.ask("Type "+exact+" to approve, or press Enter to skip","")
    if err!=nil{return false,err}
    return v==exact,nil
}

func (m *cliMenu) guidedScan() error {
    fmt.Fprintln(m.out,"\n  VULNORA  /  GUIDED SECURITY ASSESSMENT")
    p,err:=m.menu("SELECT APPLICATION PROFILE", []string{
        "Generic PHP application", "DVWA (authenticated laboratory)",
        "Mutillidae II (credential login)", "Vulnora controlled loopback lab",
    },false)
    if err!=nil || p==0 {return err}
    profile:=guidedProfile(p)

    target,err:=m.promptTarget()
    if err!=nil{return err}
    parsed,_:=url.Parse(target)
    cfg:=m.cfg
    // Protect users from applying the high-rate 8080 lab preset elsewhere.
    if profile==guidedLab {
        if target!="http://127.0.0.1:8080/" {
            return fmt.Errorf("controlled lab profile requires exact http://127.0.0.1:8080/; use Generic PHP for other targets")
        }
        cfg.scope="path"; cfg.maxPages=60; cfg.maxRequests=240; cfg.maxActive=90; cfg.timeout="10s"
    }
    if profile==guidedDVWA {
        // Budget for automatic DVWA compatibility workflows and optional
        // browser verification; the scanner still applies its own ceilings.
        if cfg.maxPages==20 {cfg.maxPages=50}
        if cfg.maxRequests==120 {cfg.maxRequests=180}
        if cfg.maxActive==20 {cfg.maxActive=32}
    }
    if profile==guidedMutillidae {
        if cfg.maxRequests==120 {cfg.maxRequests=160}

        ip:=net.ParseIP(parsed.Hostname())
        if parsed.Scheme!="http" || parsed.EscapedPath()!="/mutillidae/" ||
            ip==nil || ip.To4()==nil || (!ip.IsPrivate() && !ip.IsLoopback()) {
            return fmt.Errorf("Mutillidae credential profile requires a private IPv4 HTTP URL with /mutillidae/ path")
        }
        cfg.scope="path"
    }
    if profile==guidedDVWA && !(parsed.Scheme=="http" || parsed.Scheme=="https") {
        return fmt.Errorf("DVWA requires an HTTP(S) laboratory URL")
    }
    if cfg.maxRequests<1 {cfg.maxRequests=120}
    if cfg.maxActive<1 {cfg.maxActive=20}

    mode,err:=m.menu("ASSESSMENT MODE",[]string{
        "Passive / non-intrusive (crawl and observe)",
        "Authorized active (bounded probes and applicable workflows)",
    },false)
    if err!=nil||mode==0{return err}
    active:=mode==2
    if profile==guidedMutillidae && !active {
        return fmt.Errorf("Mutillidae credential login requires active authorization; choose Authorized active")
    }
    if active {
        ok,e:=m.guidedApprove("Active checks can send requests that modify application state. Confirm you own or are explicitly permitted to assess this exact target.","AUTHORIZE")
        if e!=nil{return e}
        if !ok{return fmt.Errorf("active authorization not granted; no requests sent")}
    }

    args:=[]string{"scan","-u",target,"-scope",cfg.scope,
        "-max-pages",strconv.Itoa(cfg.maxPages),
        "-max-requests",strconv.Itoa(cfg.maxRequests),
        "-max-active-requests",strconv.Itoa(cfg.maxActive),
        "-timeout",cfg.timeout}
    if active {args=append(args,"-active","-authorize-lab")}
    approvals:=[]guidedApproval{}
    authLabel:="Anonymous"
    switch profile {
    case guidedGeneric:
        auth, e:=m.menu("GENERIC PHP / AUTHENTICATION",[]string{
            "Unauthenticated (anonymous)",
            "Authenticated with one session-cookie environment variable",
            "Multiple login contexts (JSON referencing cookie environment variables)",
        },false)
        if e!=nil||auth==0{return e}
        switch auth {
        case 2:
            env,e:=m.guidedEnv("Session-cookie environment variable","VULNORA_SESSION_COOKIE")
            if e!=nil{return e}
            args=append(args,"-session-cookie-env",env)
            authLabel="Session cookie from environment"
        case 3:
            path,e:=m.ask("Authentication contexts JSON file (names and cookie_env only)","")
            if e!=nil{return e}
            st,e:=os.Stat(path)
            if e!=nil||st.IsDir(){return fmt.Errorf("authentication contexts JSON file not found")}
            args=append(args,"-auth-contexts",path)
            authLabel="Named login contexts"
        }
    case guidedDVWA:
        env,e:=m.guidedEnv("DVWA session-cookie environment variable","VULNORA_SESSION_COOKIE")
        if e!=nil{return e}
        args=append(args,"-session-cookie-env",env)
        authLabel="DVWA cookie (including PHPSESSID and security)"
        if active {
            ok,e:=m.guidedApprove("Enable optional bounded Playwright/Chromium browser XSS proof?","BROWSER YES")
            if e!=nil{return e}
            if ok {args=append(args,"-browser-xss")}
        }
    case guidedMutillidae:
        user,e:=m.guidedEnv("Mutillidae username environment variable","VULNORA_MUT_USER")
        if e!=nil{return e}
        pass,e:=m.guidedEnv("Mutillidae password environment variable","VULNORA_MUT_PASSWORD")
        if e!=nil{return e}
        args=append(args,"-mutillidae-user-env",user,"-mutillidae-password-env",pass)
        authLabel="Mutillidae credential login"
        level,e:=m.menu("MUTILLIDAE SECURITY PROFILE",[]string{"Level 0 (vulnerable)", "Level 5 (secure)", "Keep application current level"},false)
        if e!=nil||level==0{return e}
        if level==1 {args=append(args,"-mutillidae-security-level","0")}
        if level==2 {args=append(args,"-mutillidae-security-level","5")}
        ok,e:=m.guidedApprove("Approve bounded Mutillidae R3 upload checks? May create inert test files. This is separate from active authorization.","UPLOAD YES")
        if e!=nil{return e}
        if ok {
            approvals=append(approvals,guidedApproval{"VULNORA_R3_UPLOAD_APPROVED","YES"})
            fmt.Fprintln(m.out,"R3 upload consent scoped to this scan; scanner still enforces workflow prerequisites and budgets.")
        }
    case guidedLab:
        authLabel="Owned, exact-loopback fixture"
        if active {
            ok,e:=m.guidedApprove("Enable controlled R8 cross-account authorization fixture?","R8 YES")
            if e!=nil{return e}
            if ok {approvals=append(approvals,guidedApproval{"VULNORA_R8_AUTHZ_APPROVED","YES"})}
            ok,e=m.guidedApprove("Enable R8 session rotation and replay lifecycle fixture?","SESSION YES")
            if e!=nil{return e}
            if ok {approvals=append(approvals,guidedApproval{"VULNORA_R8_LIFECYCLE_APPROVED","YES"})}
            ok,e=m.guidedApprove("Enable pinned R1 file-inclusion canary for this owned fixture?","CANARY YES")
            if e!=nil{return e}
            if ok {args=append(args,"-fi-canary","r1-fi-canary.txt","-fi-marker","VULNORA_R1_PAIRED_CANARY_2026_65")}
        }
    }
    output,err:=m.ask("Report JSON (also generates HTML and Markdown)",m.outputName())
    if err!=nil{return err}
    if output=="" {return fmt.Errorf("report path is required")}
    if parent:=filepath.Dir(output);parent!="." {
        if st,e:=os.Stat(parent);e!=nil||!st.IsDir(){return fmt.Errorf("report output directory does not exist")}
    }
    args=append(args,"-output",output)
    fmt.Fprintln(m.out,"\n  ┏━━━━━━━━━━━━━━━━━ SCAN REVIEW ━━━━━━━━━━━━━━━━━┓")
    fmt.Fprintf(m.out,"  Target       %s\n",target)
    fmt.Fprintf(m.out,"  Mode         %s\n",map[bool]string{true:"AUTHORIZED ACTIVE",false:"PASSIVE"}[active])
    fmt.Fprintf(m.out,"  Auth         %s\n",authLabel)
    fmt.Fprintf(m.out,"  Scope        %s   Pages: %d   Requests: %d   Active cap: %d\n",
        cfg.scope,cfg.maxPages,cfg.maxRequests,cfg.maxActive)
    fmt.Fprintf(m.out,"  Report       %s\n",output)
    fmt.Fprintln(m.out,"  Workflows    Automatic discovery; skipped/inapplicable recorded")
    if len(approvals)>0 {
        fmt.Fprintln(m.out,"  Lab consent  Dedicated environment approvals enabled only during this scan")
    }
    fmt.Fprintln(m.out,"  ┗━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┛")
    confirm,err:=m.ask("Start authorized scan? (yes/no)","no")
    if err!=nil{return err}
    if !strings.EqualFold(confirm,"yes") {
        fmt.Fprintln(m.out,"Scan cancelled. No requests sent.")
        return nil
    }
    return cliWithApprovalEnv(approvals,func()error{return m.completedScan(args)})
}


// newAssessment is the sole interactive scanning wizard. It delegates the
// actual assessment to "scan" and never bypasses scanner prerequisites.
func (m *cliMenu) newAssessment(kind int) error {
    target, err := m.promptTarget()
    if err != nil { return err }
    parsed, err := url.Parse(target)
    if err != nil { return err }

    // Explicit full-scan preset. The 90 active budget is reserved for
    // approved loopback HTTP labs; private non-loopback labs allow 80.
    maxActive := 20
    ip := net.ParseIP(parsed.Hostname())
    privateLab := parsed.Scheme == "http" && ip != nil && ip.To4() != nil && (ip.IsPrivate() || ip.IsLoopback())
    loopbackLab := privateLab && ip.IsLoopback()
    if privateLab { maxActive = 80 }
    if loopbackLab { maxActive = 90 }

    var ids []string
    var categories []string
    if kind == 2 {
        defs, loadErr := workflow.Load(cliAssessmentWorkflowDir(), workflow.DefaultRegistry())
        if loadErr != nil { return fmt.Errorf("workflow catalog: %w", loadErr) }
        group := map[string][]string{}
        for _,d := range defs {
            category := workflowCatalogCategory(d)
            group[category] = append(group[category],d.ID)
        }
        fmt.Fprintln(m.out,"\n  SELECT VULNERABILITIES")
        choices := []string{}
        for _,c := range catalogSections {
            if len(group[c.code]) == 0 { continue }
            choices = append(choices,c.code)
            fmt.Fprintf(m.out,"    %d. %-6s %-33s %d workflows\n",len(choices),c.code,c.label,len(group[c.code]))
        }
        raw,askErr := m.ask("Categories (comma-separated numbers, e.g. 3,6)", "")
        if askErr != nil { return askErr }
        selected := map[string]bool{}
        unique := map[string]bool{}
        for _,part := range strings.Split(raw,",") {
            n,convErr := strconv.Atoi(strings.TrimSpace(part))
            if convErr != nil || n < 1 || n > len(choices) {
                return fmt.Errorf("invalid vulnerability selection %q",strings.TrimSpace(part))
            }
            code := choices[n-1]
            if selected[code] { continue }
            selected[code] = true
            categories = append(categories,code)
            for _,id := range group[code] {
                if unique[id] { continue }
                unique[id] = true
                ids = append(ids,id)
            }
        }
        if len(ids)==0 { return fmt.Errorf("select at least one vulnerability") }
    }

    fmt.Fprintln(m.out,"\n  AUTHENTICATION")
    auth, err := m.menu("AUTHENTICATION",[]string{
        "None (unauthenticated)", "Session cookie (existing environment variable)",
        "Mutillidae credentials (existing environment variables)",
    },false)
    if err!=nil || auth==0 {return err}

    args := []string{"scan","-u",target,"-scope","path",
        "-max-pages","60","-max-requests","240",
        "-max-active-requests",strconv.Itoa(maxActive),"-timeout","10s"}
    authLabel := "None"
    if auth==2 {
        name,e := m.guidedEnv("Session-cookie environment variable","VULNORA_SESSION_COOKIE")
        if e!=nil {return e}
        args=append(args,"-session-cookie-env",name)
        authLabel="Session cookie"
    }
    if auth==3 {
        if !privateLab || parsed.EscapedPath()!="/mutillidae/" {
            return fmt.Errorf("Mutillidae credential mode requires an approved private HTTP /mutillidae/ lab")
        }
        username,e := m.guidedEnv("Username environment variable","VULNORA_MUT_USER")
        if e!=nil {return e}
        password,e := m.guidedEnv("Password environment variable","VULNORA_MUT_PASSWORD")
        if e!=nil {return e}
        args=append(args,"-mutillidae-user-env",username,"-mutillidae-password-env",password)
        authLabel="Mutillidae credentials"
    }

    // Passive means no active workflow probes, regardless of selected category.
    active := kind != 3
    if active {args=append(args,"-active","-authorize-lab")}
    if kind==2 {args=append(args,"-workflow-ids",strings.Join(ids,","))}

    // Pinned fixture options must never be inferred from a different target.
    pinned := loopbackLab && parsed.Hostname()=="127.0.0.1" && parsed.Port()=="8080" &&
        (parsed.EscapedPath()=="/" || parsed.EscapedPath()=="")
    selected := func(code string) bool {
        if kind==1 {return true}
        for _,c:=range categories {if c==code{return true}}
        return false
    }
    approvals := []guidedApproval{}
    if active && pinned {
        if selected("R1") {
            args=append(args,"-fi-canary","r1-fi-canary.txt",
                "-fi-marker","VULNORA_R1_PAIRED_CANARY_2026_65")
        }
        if selected("R8") {
            approvals=append(approvals,
                guidedApproval{"VULNORA_R8_AUTHZ_APPROVED","YES"},
                guidedApproval{"VULNORA_R8_LIFECYCLE_APPROVED","YES"})
        }
        if selected("R3") {
            approvals=append(approvals,guidedApproval{"VULNORA_R3_UPLOAD_APPROVED","YES"})
        }
    }

    directory := m.cfg.outputDir
    if directory=="" || directory=="." {
        directory=os.Getenv("LOCALAPPDATA")
        if directory=="" {directory,err=os.UserCacheDir();if err!=nil{return err}}
        directory=filepath.Join(directory,"Vulnora","Reports")
    }
    if err=os.MkdirAll(directory,0700);err!=nil{return fmt.Errorf("report directory: %w",err)}
    defaultReport:=filepath.Join(directory,"vulnora-scan-"+strconv.FormatInt(time.Now().UnixNano(),10)+".json")
    output,e:=m.ask("JSON report (HTML and Markdown generated automatically)",defaultReport)
    if e!=nil{return e}
    if !strings.EqualFold(filepath.Ext(output),".json") {return fmt.Errorf("report filename must end with .json")}
    if e=os.MkdirAll(filepath.Dir(output),0700);e!=nil{return e}
    args=append(args,"-output",output)

    fmt.Fprintln(m.out,"\n  SCAN REVIEW")
    fmt.Fprintf(m.out,"  Target          %s\n",target)
    fmt.Fprintf(m.out,"  Mode            %s\n",map[bool]string{true:"Active",false:"Passive"}[active])
    fmt.Fprintf(m.out,"  Authentication  %s\n",authLabel)
    fmt.Fprintf(m.out,"  Limits          path | pages 60 | requests 240 | active %d | 10s\n",maxActive)
    if kind==2 {fmt.Fprintf(m.out,"  Categories      %s (%d workflows)\n",strings.Join(categories,", "),len(ids))}
    if pinned && active {
        fmt.Fprintln(m.out,"  Owned fixture   Applicable R1/R3/R8 controls enabled for this scan")
    } else {
        fmt.Fprintln(m.out,"  Lab controls    Pinned-fixture tests disabled for this target")
    }
    fmt.Fprintf(m.out,"  Report          %s\n",output)
    if active {
        confirm,e:=m.ask("Type AUTHORIZE ALL to approve this scan and eligible lab actions","")
        if e!=nil{return e}
        if confirm!="AUTHORIZE ALL" {fmt.Fprintln(m.out,"Scan cancelled; no requests sent.");return nil}
    } else {
        confirm,e:=m.ask("Start passive scan? (yes/no)","no")
        if e!=nil{return e}
        if !strings.EqualFold(confirm,"yes") {fmt.Fprintln(m.out,"Scan cancelled.");return nil}
    }
    return cliWithApprovalEnv(approvals,func()error{return m.completedScan(args)})
}

 
// cliAssessmentWorkflowDir honors installed definitions and explicit data-dir
// overrides. When go test runs from cmd/vulnora in a source checkout, the
// workflow directory is two levels above the package directory.
func cliAssessmentWorkflowDir() string {
    path := installedAsset("workflows")
    if st, err := os.Stat(path); err == nil && st.IsDir() {
        return path
    }
    // Do not substitute source assets for an incomplete managed installation.
    if root := installationRoot(); root != "" {
        if _, err := os.Stat(filepath.Join(root,"manifest.json")); err == nil {
            return path
        }
    }
    sourcePath := filepath.Join("..","..","workflows")
    if st, err := os.Stat(sourcePath); err == nil && st.IsDir() {
        return sourcePath
    }
    return path
}
