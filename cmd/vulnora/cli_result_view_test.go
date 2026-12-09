package main

import (
    "bufio"
    "bytes"
    "encoding/json"
    "errors"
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
    path:=filepath.Join(dir,"scan.json")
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

    summary,err:=cliLoadScanSummary(path)
    if err!=nil{t.Fatal(err)}
    var out bytes.Buffer
    // Results navigation: summary(4), structured findings(1), saved paths(6), return(7).
    m:=cliMenu{reader:bufio.NewReader(strings.NewReader("4\n\n1\n\n6\n\n7\n")),out:&out}
    if err:=m.scanResultsMenu(path,summary);err!=nil && !errors.Is(err,errCLIReturnMainMenu){
        t.Fatal(err)
    }
    actual:=out.String()
    for _,item:=range []string{"ASSESSMENT RESULTS","Findings     1","HTTP         116","SQL boolean differential","CWE-89","A03","-summary.html"} {
        if !strings.Contains(actual,item){t.Errorf("missing %q in post-scan experience: %s",item,actual)}
    }
    for _,secret:=range []string{"SENSITIVE_RESPONSE_BODY","DO_NOT_SHOW"}{
        if strings.Contains(actual,secret){t.Errorf("secret leaked into result menu")}
    }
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

func TestCLIAttackSurfaceListsDiscoveryAndRedactsQueryValues(t *testing.T) {
    report:=cliScanSummary{
        Target:"http://127.0.0.1:8080/",
        Endpoints:[]cliEndpoint{
            {URL:"http://127.0.0.1:8080/page.php?file=secret_value",Parameters:[]string{"file","id"}},
            {URL:"http://127.0.0.1:8080/index.php",Parameters:nil},
        },
        Forms:[]cliForm{
            {Page:"http://127.0.0.1:8080/",Action:"http://127.0.0.1:8080/login.php?token=LEAK",Method:"post",Fields:[]string{"username","password"}},
        },
        Technologies:[]cliTechnology{
            {Name:"PHP",Evidence:"X-Powered-By header",Confidence:"high"},
        },
    }
    var out bytes.Buffer
    cliPrintAttackSurface(&out,report)
    got:=out.String()
    for _,want:=range []string{
        "ATTACK SURFACE","ENDPOINTS (2)","http://127.0.0.1:8080/page.php","params: file, id",
        "FORMS (1)","[POST] http://127.0.0.1:8080/login.php","fields: password, username",
        "TECHNOLOGIES (1)","PHP","X-Powered-By header",
        "PARAMETER INDEX (4 unique)","file","id","password","username",
    }{
        if !strings.Contains(got,want){t.Errorf("attack surface missing %q in:\n%s",want,got)}
    }
    // Query-string values must never be rendered; only names.
    for _,secret:=range []string{"secret_value","token=LEAK","LEAK"}{
        if strings.Contains(got,secret){t.Errorf("query value %q leaked into attack surface",secret)}
    }
}

func TestCLIAttackSurfaceDeduplicatesEndpointsAndForms(t *testing.T) {
    report:=cliScanSummary{
        Target:"http://127.0.0.1:8080/",
        Endpoints:[]cliEndpoint{
            {URL:"http://127.0.0.1:8080/instructions.php",Parameters:nil},
            {URL:"http://127.0.0.1:8080/instructions.php?doc=x",Parameters:[]string{"doc"}},
            {URL:"http://127.0.0.1:8080/instructions.php?doc=y",Parameters:[]string{"doc"}},
            {URL:"http://127.0.0.1:8080/fi/?page=a",Parameters:[]string{"page"}},
            {URL:"http://127.0.0.1:8080/fi/?page=b",Parameters:[]string{"page"}},
        },
        Forms:[]cliForm{
            {Action:"http://127.0.0.1:8080/sqli/",Method:"get",Fields:[]string{"id","Submit"}},
            {Action:"http://127.0.0.1:8080/sqli/",Method:"get",Fields:[]string{"Submit","id"}},
        },
    }
    var out bytes.Buffer
    cliPrintAttackSurface(&out,report)
    got:=out.String()
    // instructions.php (union doc) + fi/ (page) = 2 unique endpoints, not 5.
    if !strings.Contains(got,"ENDPOINTS (2)"){t.Errorf("endpoints not merged to 2:\n%s",got)}
    if !strings.Contains(got,"FORMS (1)"){t.Errorf("duplicate forms not collapsed to 1:\n%s",got)}
    if strings.Count(got,"instructions.php")!=1{t.Errorf("instructions.php listed more than once:\n%s",got)}
    if !strings.Contains(got,"params: doc"){t.Errorf("merged endpoint lost its parameter:\n%s",got)}
}

func TestCLIAttackSurfaceHandlesEmptyDiscovery(t *testing.T) {
    var out bytes.Buffer
    cliPrintAttackSurface(&out,cliScanSummary{Target:"http://x/"})
    got:=out.String()
    for _,want:=range []string{"No endpoints were discovered","No forms were discovered","No technologies were fingerprinted","No notable paths were surfaced","No cookies were set during the crawl","No input parameters were observed"}{
        if !strings.Contains(got,want){t.Errorf("empty attack surface missing %q",want)}
    }
}

func TestCLIAttackSurfaceSurfacesNotablePathsAndCookies(t *testing.T) {
    report:=cliScanSummary{
        Target:"http://127.0.0.1:8080/",
        Endpoints:[]cliEndpoint{
            {URL:"http://127.0.0.1:8080/phpinfo.php"},
            {URL:"http://127.0.0.1:8080/config/config.inc.php.dist"},
            {URL:"http://127.0.0.1:8080/about.php"},
            {URL:"http://127.0.0.1:8080/admin/clients.xls"},
            {URL:"http://127.0.0.1:8080/cgi.exe"},
            {URL:"http://127.0.0.1:8080/swagger/index.html"},
        },
        CookiesObserved:[]cliCookie{
            {Name:"PHPSESSID",HTTPOnly:false,Secure:false,SameSite:false,SessionLike:true},
            {Name:"theme",HTTPOnly:true,Secure:true,SameSite:true},
        },
    }
    var out bytes.Buffer
    cliPrintAttackSurface(&out,report)
    got:=out.String()
    for _,want:=range []string{
        "NOTABLE PATHS (5)","phpinfo.php","config.inc.php.dist","clients.xls","cgi.exe","swagger","not assessed as vulnerable",
        "COOKIES OBSERVED (2)","PHPSESSID","attributes: none","[session-like]","theme","HttpOnly, Secure, SameSite",
    }{
        if !strings.Contains(got,want){t.Errorf("surface missing %q in:\n%s",want,got)}
    }
    // about.php is not a sensitive pattern and must not be flagged notable
    // (5 of the 6 endpoints are notable; about.php is the one left out).
    if strings.Contains(got,"NOTABLE PATHS (6)"){t.Errorf("non-sensitive path incorrectly flagged notable:\n%s",got)}
}

func TestCLIDiscoveryResultsMenuAutoShowsMapAndOffersNoAssessment(t *testing.T) {
    report:=cliScanSummary{
        Target:"http://127.0.0.1:8080/",Status:"completed",
        Endpoints:[]cliEndpoint{{URL:"http://127.0.0.1:8080/index.php",Parameters:[]string{"q"}}},
    }
    var out bytes.Buffer
    // Discovery menu: return to main (option 3).
    m:=cliMenu{reader:bufio.NewReader(strings.NewReader("3\n")),out:&out,discovery:true}
    if err:=m.scanResultsMenu("scan.json",report);err!=nil&&!errors.Is(err,errCLIReturnMainMenu){
        t.Fatal(err)
    }
    got:=out.String()
    // The map is auto-shown before any selection, and the menu is recon-only.
    if !strings.Contains(got,"ATTACK SURFACE"){t.Errorf("discovery menu did not auto-show the map:\n%s",got)}
    if !strings.Contains(got,"PASSIVE RECON — NEXT ACTION"){t.Errorf("missing recon menu title:\n%s",got)}
    if strings.Contains(got,"structured findings")||strings.Contains(got,"HTML evidence report"){
        t.Errorf("discovery menu offered assessment actions it should not:\n%s",got)
    }
}

func TestCLIOpenSavedDiscoveryReportUsesReconView(t *testing.T) {
    dir:=t.TempDir()
    path:=filepath.Join(dir,"scan.json")
    report:=map[string]any{
        "target":"http://127.0.0.1:8080/","status":"completed","discovery_only":true,
        "endpoints":[]any{map[string]any{"url":"http://127.0.0.1:8080/index.php","parameters":[]any{"q"}}},
    }
    b,_:=json.Marshal(report)
    if e:=os.WriteFile(path,b,0600);e!=nil{t.Fatal(e)}
    var out bytes.Buffer
    m:=cliMenu{reader:bufio.NewReader(strings.NewReader("3\n")),out:&out}
    if err:=m.openSavedScan(path);err!=nil&&!errors.Is(err,errCLIReturnMainMenu){t.Fatal(err)}
    got:=out.String()
    if !strings.Contains(got,"PASSIVE RECON — NEXT ACTION"){t.Errorf("saved discovery report did not open in recon view:\n%s",got)}
    if strings.Contains(got,"HTML evidence report"){t.Errorf("recon view offered HTML report option:\n%s",got)}
    // Opening a saved discovery report must not leave m.discovery set for later reports.
    if m.discovery{t.Error("m.discovery leaked after openSavedScan")}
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
