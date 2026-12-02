package main

import (
    "fmt"
    "net"
    "net/url"
    "os"
    "path/filepath"
    "strconv"
    "strings"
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
