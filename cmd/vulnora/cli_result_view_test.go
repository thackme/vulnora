package main

import (
    "bytes"
    "encoding/json"
    "os"
    "path/filepath"
    "strings"
    "testing"
)

func TestCLIStyledBannersUseSelectedVariant(t *testing.T) {
    if len(cliBanners)<4 {t.Fatalf("need multiple professional banner designs, got %d",len(cliBanners))}
    for i,style:=range cliBanners {
        if !strings.Contains(style,"VULNORA") && !strings.Contains(style,"V  U  L  N  O  R  A") &&
            !strings.Contains(style,"██╗") && !strings.Contains(style,"__     __") {
            t.Fatalf("style %d is missing readable brand text",i)
        }
        if got:=cliStyledBanner(style,false);got!=style {
            t.Fatal("unstyled menu must preserve text without ANSI")
        }
    }
    t.Setenv("NO_COLOR","")
    for _,style:=range cliBanners {
        if strings.Contains(cliStyledBanner(style,true),"\x1b[") {t.Fatal("NO_COLOR must suppress decoration")}
    }
}

func TestCLICommandCatalogCoversAllSupportedGroups(t *testing.T) {
    groups:=cliCommandGroups()
    if len(groups)<4 {t.Fatal("missing advanced command categories")}
    listed:=map[string]bool{}
    for _,group:=range groups {
        for _,c:=range group.commands {
            if listed[c.name]||c.syntax==""||c.detail=="" {t.Fatalf("duplicate or incomplete command %s",c.name)}
            listed[c.name]=true
        }
    }
    for _,name:=range []string{
        "scan","plan","evidence-report","advisory-update","advisory-check","assessment-plan",
        "input-inventory","input-plan","request-templates","request-prepare","request-compose",
        "request-workflow","request-header-templates","request-operation","request-get-compare",
        "request-runtime-check","binding-map","assessment-reconcile","readiness","preflight",
        "dvwa-command-post","dvwa-xss-reflect","dvwa-sql-confirm","dvwa-sql-compare",
        "dvwa-r8-authz","auth-workflow","auth-discover","auth-sql-check",
        "doctor","version","check-update","update","list","help",
    }{
        if !listed[name]{t.Errorf("missing CLI command option %s",name)}
    }
}

func TestCLICommandArgumentsNeverInterpretShellOrRawCookies(t *testing.T) {
    args,err:=cliSplitArguments(`-u "http://127.0.0.1:8080/" -output "D:\My Reports\scan.json"`)
    if err!=nil||len(args)!=4||args[3]!=`D:\My Reports\scan.json`{t.Fatalf("bad safe argument parser %v %v",args,err)}
    if _,err:=cliSplitArguments(`-output "unfinished`);err==nil {t.Fatal("unterminated quote accepted")}
    for _,args:=range [][]string{{"-cookie","PHPSESSID=secret"},{"-cookie=secret"},{"--cookie=secret"}}{
        if err:=cliRejectInlineSecrets(args);err==nil {t.Fatalf("raw cookie passed: %v",args)}
    }
}

func TestCLICompletedScanStructuredFindingsAndHTMLLocation(t *testing.T) {
    dir:=t.TempDir()
    script:="1\n3\nhttps://example.org/\n1\n"+filepath.Join(dir,"scan.json")+"\nyes\n1\n\n5\n\n6\n0\n0\n"
    var out bytes.Buffer
    runs:=0
    err:=cliHome(strings.NewReader(script),&out,true,func(args []string)error{
        runs++
        if len(args)==0||args[0]!="scan"{t.Fatalf("unexpected command: %v",args)}
        path:=""
        for i:=0;i+1<len(args);i++ {if args[i]=="-output"{path=args[i+1]}}
        if path==""{t.Fatal("scan missing output")}
        report:=map[string]any{
            "target":"https://example.org/","status":"completed",
            "stats":map[string]any{"pages_crawled":23,"requests_total":116,"active_requests":85,"workflows_executed":15,"workflows_skipped":14},
            "findings":[]any{map[string]any{
                "name":"SQL boolean differential","rule_id":"r6-test","severity":"medium",
                "status":"confirmed","cwe":"CWE-89","owasp":"A03","url":"https://example.org/sql",
                "exploitability_status":"bounded_effect_verified","evidence":"SENSITIVE_RESPONSE_BODY",
            }},
            "observations":[]any{map[string]any{"name":"Header disclosure","severity":"info"}},
            "cookie":"DO_NOT_SHOW",
        }
        b,e:=json.Marshal(report);if e!=nil{t.Fatal(e)}
        if e=os.WriteFile(path,b,0600);e!=nil{t.Fatal(e)}
        return nil
    })
    if err!=nil{t.Fatal(err)}
    actual:=out.String()
    for _,item:=range []string{"ASSESSMENT RESULTS","Findings     1","HTTP         116","SQL boolean differential","CWE-89","A03","-summary.html"} {
        if !strings.Contains(actual,item){t.Errorf("missing %q in post-scan experience: %s",item,actual)}
    }
    for _,secret:=range []string{"SENSITIVE_RESPONSE_BODY","DO_NOT_SHOW"}{
        if strings.Contains(actual,secret){t.Errorf("secret leaked into result menu")}
    }
    if runs!=1{t.Fatalf("expected one scan and its results, got %d",runs)}
}

func TestCLILoadScanSummaryRejectsNonScanAndHTMLFilePaths(t *testing.T) {
    root:=t.TempDir()
    input:=filepath.Join(root,"scan.json")
    if e:=os.WriteFile(input,[]byte(`{"foo":true}`),0600);e!=nil{t.Fatal(e)}
    if _,err:=cliLoadScanSummary(input);err==nil{t.Fatal("arbitrary JSON treated as scan")}
    for _,name:=range []string{"report.txt","report.htm"} {
        if err:=cliOpenLocalHTML(filepath.Join(root,name));err==nil{t.Fatalf("opened non-html path %s",name)}
    }
    if got:=cliDerivedHTMLPath(filepath.Join(root,"scan.json"));got!=filepath.Join(root,"scan-summary.html"){
        t.Fatalf("wrong HTML path %q",got)
    }
}

func TestCLIStructuredFindingsUseHumanReadableLabels(t *testing.T) {
    t.Setenv("NO_COLOR", "")
    var out bytes.Buffer
    report:=cliScanSummary{Findings:[]cliFinding{
        {Name:"Controlled local file inclusion",Severity:"medium",Status:"confirmed",
            RuleID:"fi-canary",CWE:"CWE-98",OWASP:"A05:2025 Injection",
            URL:"http://127.0.0.1:8080/r1-fi-positive.php?token=secret",
            Parameter:"page"},
        {Name:"PHP technology disclosure",Severity:"info",Status:"potential",
            RuleID:"php-version-header",Exploitability:"bounded_effect_verified"},
    }}
    cliPrintStructuredFindings(&out,report,false)
    got:=out.String()
    for _,want:=range []string{
        "01. Controlled local file inclusion","Severity        MEDIUM",
        "Evidence        Confirmed by available evidence",
        "Exploitability  Not established","Input parameter page",
        "Classification  CWE: CWE-98","Detection rule  fi-canary",
        "Evidence        Potential - further verification needed",
        "Controlled effect verified (limited test)","For supporting evidence and remediation",
    }{
        if !strings.Contains(got,want){t.Errorf("missing %q in findings screen: %s",want,got)}
    }
    if strings.Contains(got,"token=secret"){t.Fatal("finding URL leaked query parameters")}
}
