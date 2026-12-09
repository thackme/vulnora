package main

import (
    "encoding/json"
    "errors"
    "fmt"
    "io"
    "os"
    "os/exec"
    "net/url"
    "path/filepath"
    "runtime"
    "sort"
    "strings"
)

type cliFinding struct {
    Name string `json:"name"`
    Severity string `json:"severity"`
    Status string `json:"status"`
    RuleID string `json:"rule_id"`
    CWE string `json:"cwe"`
    OWASP string `json:"owasp"`
    URL string `json:"url"`
    Parameter string `json:"parameter"`
    Exploitability string `json:"exploitability_status"`
    CVSS *struct { Score float64 `json:"score"`; Version string `json:"version"` } `json:"cvss"`
}
type cliScanStats struct {
    Pages int `json:"pages_crawled"`
    Requests int `json:"requests_total"`
    Active int `json:"active_requests"`
    Executed int `json:"workflows_executed"`
    Skipped int `json:"workflows_skipped"`
}
type cliEndpoint struct {
    URL string `json:"url"`
    Parameters []string `json:"parameters"`
}
type cliForm struct {
    Page string `json:"page"`
    Action string `json:"action"`
    Method string `json:"method"`
    Fields []string `json:"fields"`
}
type cliTechnology struct {
    Name string `json:"name"`
    Evidence string `json:"evidence"`
    Confidence string `json:"confidence"`
}
type cliCookie struct {
    Name string `json:"name"`
    HTTPOnly bool `json:"httponly"`
    Secure bool `json:"secure"`
    SameSite bool `json:"samesite"`
    SessionLike bool `json:"session_like"`
}
type cliScanSummary struct {
    Target string `json:"target"`
    Status string `json:"status"`
    Stats cliScanStats `json:"stats"`
    Findings []cliFinding `json:"findings"`
    Observations []cliFinding `json:"observations"`
    DiscoveryOnly bool `json:"discovery_only"`
    Endpoints []cliEndpoint `json:"endpoints"`
    Forms []cliForm `json:"forms"`
    Technologies []cliTechnology `json:"technologies"`
    CookiesObserved []cliCookie `json:"cookies_observed"`
}

// Only deserialize safe presentation fields. Never render raw evidence,
// arbitrary text keys, cookies, response bodies or payloads.
func cliLoadScanSummary(path string) (cliScanSummary,error) {
    var out cliScanSummary
    if filepath.Ext(path)!=".json" {return out,errors.New("scan result must be a JSON file")}
    f,err:=os.Open(path);if err!=nil{return out,err};defer f.Close()
    st,err:=f.Stat();if err!=nil{return out,err}
    if !st.Mode().IsRegular()||st.Size()>16*1024*1024 {
        return out,errors.New("scan result must be a regular file under 16 MiB")
    }
    if err:=json.NewDecoder(io.LimitReader(f,16*1024*1024+1)).Decode(&out);err!=nil{return out,err}
    if out.Target==""&&out.Status=="" {return out,errors.New("not a Vulnora scan report")}
    return out,nil
}

func cliSafeLabel(v string) string {
    s:=cliCleanText(v)
    if s=="" {return "-"}
    return s
}

// Finding URLs are shown without userinfo, queries or fragments. The full
// redacted evidence report remains available separately.
func cliSafeFindingURL(raw string) string {
    parsed,err:=url.Parse(raw)
    if err!=nil {return "-"}
    parsed.User=nil
    parsed.RawQuery=""
    parsed.ForceQuery=false
    parsed.Fragment=""
    return cliSafeLabel(parsed.String())
}

func cliPrintScanSummary(out io.Writer, data cliScanSummary) {
    fmt.Fprintln(out,"")
    fmt.Fprintln(out,"  ━━━━━━━━━━━━━━ ASSESSMENT RESULTS ━━━━━━━━━━━━━━")
    fmt.Fprintf(out,"  Target       %s\n",cliSafeLabel(data.Target))
    fmt.Fprintf(out,"  Status       %s\n",cliSafeLabel(data.Status))
    fmt.Fprintf(out,"  Findings     %d   Observations  %d\n",len(data.Findings),len(data.Observations))
    fmt.Fprintf(out,"  HTTP         %d   Active        %d   Pages       %d\n",data.Stats.Requests,data.Stats.Active,data.Stats.Pages)
    fmt.Fprintf(out,"  Workflows    %d executed / %d skipped\n",data.Stats.Executed,data.Stats.Skipped)
    counts:=map[string]int{}
    for _,f:=range data.Findings {counts[strings.ToLower(f.Severity)]++}
    fmt.Fprintf(out,"  Severity     Critical %d  High %d  Medium %d  Low %d  Info %d\n",
        counts["critical"],counts["high"],counts["medium"],counts["low"],counts["info"])
    fmt.Fprintln(out,"  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
}

// A concise finding index stays on the results menu at all times; details
// are one selection away, instead of returning immediately to another scan.
func cliPrintResultHighlights(out io.Writer, data cliScanSummary) {
    fmt.Fprintln(out,"  FINDING INDEX")
    if len(data.Findings)==0 {
        fmt.Fprintln(out,"  No application findings were recorded.")
        return
    }
    limit:=len(data.Findings);if limit>8{limit=8}
    for i,f:=range data.Findings[:limit] {
        fmt.Fprintf(out,"  %02d  %-8s %-10s %s\n",i+1,
            strings.ToUpper(cliSafeLabel(f.Severity)),strings.ToUpper(cliSafeLabel(f.Status)),cliSafeLabel(f.Name))
    }
    if len(data.Findings)>limit {
        fmt.Fprintf(out,"  +%d additional findings; choose View structured findings for all.\n",len(data.Findings)-limit)
    }
    fmt.Fprintln(out,"")
}

// Present one finding at a time in plain language, without conflating
// "confirmed finding" with unrestricted exploitability.
func cliFindingStatusLabel(status string) string {
    switch strings.ToLower(strings.TrimSpace(status)) {
    case "confirmed": return "Confirmed by available evidence"
    case "potential": return "Potential - further verification needed"
    case "inconclusive": return "Inconclusive - evidence insufficient"
    case "negative": return "Not reproduced in this assessment"
    default: return cliSafeLabel(status)
    }
}

func cliExploitabilityLabel(status string) string {
    switch strings.ToLower(strings.TrimSpace(status)) {
    case "bounded_effect_verified": return "Controlled effect verified (limited test)"
    case "", "-", "not_assessed", "unknown": return "Not established"
    default: return cliSafeLabel(strings.ReplaceAll(status, "_", " "))
    }
}

func cliPrintStructuredFindings(out io.Writer, data cliScanSummary, observations bool) {
    findings:=append([]cliFinding(nil),data.Findings...)
    title:="FINDINGS"
    if observations {findings=append([]cliFinding(nil),data.Observations...);title="OBSERVATIONS"}
    rank:=map[string]int{"critical":0,"high":1,"medium":2,"low":3,"info":4}
    sort.SliceStable(findings,func(i,j int)bool{
        a,ok:=rank[strings.ToLower(findings[i].Severity)];if !ok {a=5}
        b,ok:=rank[strings.ToLower(findings[j].Severity)];if !ok {b=5}
        return a<b
    })
    fmt.Fprintf(out,"\n  %s (%d)\n",title,len(findings))
    if len(findings)==0 {fmt.Fprintln(out,"  None recorded.");return}
    fmt.Fprintln(out,"  ------------------------------------------------------------")
    for i,f:=range findings {
        fmt.Fprintf(out,"\n  %02d. %s\n",i+1,cliSafeLabel(f.Name))
        fmt.Fprintf(out,"      Severity        %s\n",strings.ToUpper(cliSafeLabel(f.Severity)))
        fmt.Fprintf(out,"      Evidence        %s\n",cliFindingStatusLabel(f.Status))
        fmt.Fprintf(out,"      Affected URL    %s\n",cliSafeFindingURL(f.URL))
        if f.Parameter!=""{fmt.Fprintf(out,"      Input parameter %s\n",cliSafeLabel(f.Parameter))}
        fmt.Fprintf(out,"      Exploitability  %s\n",cliExploitabilityLabel(f.Exploitability))
        if f.CVSS!=nil {
            fmt.Fprintf(out,"      CVSS %s         %.1f (source-rated, not target-specific)\n",cliSafeLabel(f.CVSS.Version),f.CVSS.Score)
        } else {
            fmt.Fprintln(out,"      CVSS            Not scored")
        }
        fmt.Fprintf(out,"      Classification  CWE: %s  |  OWASP: %s\n",cliSafeLabel(f.CWE),cliSafeLabel(f.OWASP))
        fmt.Fprintf(out,"      Detection rule  %s\n",cliSafeLabel(f.RuleID))
        if i<len(findings)-1 {fmt.Fprintln(out,"  ------------------------------------------------------------")}
    }
    fmt.Fprintln(out,"\n  For supporting evidence and remediation, open the HTML report.")
}

// cliParameterIndex returns the sorted, de-duplicated set of every input name
// observed across discovered endpoints and forms. Names only; no values.
func cliParameterIndex(data cliScanSummary) []string {
    seen:=map[string]bool{}
    for _,e:=range data.Endpoints {
        for _,p:=range e.Parameters {
            if n:=cliCleanText(p);n!="" {seen[n]=true}
        }
    }
    for _,f:=range data.Forms {
        for _,field:=range f.Fields {
            if n:=cliCleanText(field);n!="" {seen[n]=true}
        }
    }
    out:=make([]string,0,len(seen))
    for n:=range seen {out=append(out,n)}
    sort.Strings(out)
    return out
}

type cliSurfaceEndpoint struct { url string; params []string }
type cliSurfaceForm struct { method, action string; fields []string }

// cliMergeEndpoints collapses discovered endpoints to one entry per safe URL,
// unioning their parameter NAMES (sorted, de-duplicated). The same path crawled
// from several referring pages otherwise appears as repeated rows.
func cliMergeEndpoints(in []cliEndpoint) []cliSurfaceEndpoint {
    params:=map[string]map[string]bool{}
    order:=[]string{}
    for _,e:=range in {
        url:=cliSafeFindingURL(e.URL)
        if url=="-" {continue}
        if _,ok:=params[url];!ok {params[url]=map[string]bool{};order=append(order,url)}
        for _,p:=range e.Parameters {
            if n:=cliCleanText(p);n!="" {params[url][n]=true}
        }
    }
    sort.Strings(order)
    out:=make([]cliSurfaceEndpoint,0,len(order))
    for _,url:=range order {
        names:=make([]string,0,len(params[url]))
        for n:=range params[url] {names=append(names,n)}
        sort.Strings(names)
        out=append(out,cliSurfaceEndpoint{url:url,params:names})
    }
    return out
}

// cliMergeForms drops exact duplicate forms (same method, safe action and field
// set), keeping genuinely distinct forms on a shared action separate.
func cliMergeForms(in []cliForm) []cliSurfaceForm {
    seen:=map[string]bool{}
    out:=[]cliSurfaceForm{}
    for _,f:=range in {
        method:=strings.ToUpper(cliSafeLabel(f.Method));if method=="-"{method="GET"}
        action:=cliSafeFindingURL(f.Action)
        fields:=cliCleanNames(f.Fields)
        sort.Strings(fields)
        key:=method+"|"+action+"|"+strings.Join(fields,",")
        if seen[key]{continue}
        seen[key]=true
        out=append(out,cliSurfaceForm{method:method,action:action,fields:fields})
    }
    sort.SliceStable(out,func(i,j int)bool{
        if out[i].action!=out[j].action {return out[i].action<out[j].action}
        return out[i].method<out[j].method
    })
    return out
}

// cliPrintAttackSurface renders the passive discovery map: endpoints, forms,
// detected technologies and a flat parameter index. Every field here is already
// collected by the passive crawl, so no new requests are made to display it.
// URLs are shown without query strings or userinfo; only parameter and field
// NAMES are listed, never their values.
func cliPrintAttackSurface(out io.Writer, data cliScanSummary) {
    fmt.Fprintf(out,"\n  ATTACK SURFACE — %s\n",cliSafeLabel(data.Target))
    fmt.Fprintln(out,"  ------------------------------------------------------------")

    // Endpoints — collapse to one row per safe URL, unioning parameter names so
    // the same path crawled from several pages is not listed repeatedly.
    endpoints:=cliMergeEndpoints(data.Endpoints)
    fmt.Fprintf(out,"\n  ENDPOINTS (%d)\n",len(endpoints))
    if len(endpoints)==0 {
        fmt.Fprintln(out,"  No endpoints were discovered in the crawl scope.")
    } else {
        for i,e:=range endpoints {
            params:="-"
            if len(e.params)>0 {params=strings.Join(e.params,", ")}
            fmt.Fprintf(out,"  %02d  %s\n      params: %s\n",i+1,e.url,cliSafeLabel(params))
        }
    }

    // Forms — drop exact duplicate (method, action, field-set) rows.
    forms:=cliMergeForms(data.Forms)
    fmt.Fprintf(out,"\n  FORMS (%d)\n",len(forms))
    if len(forms)==0 {
        fmt.Fprintln(out,"  No forms were discovered.")
    } else {
        for i,f:=range forms {
            fields:="-"
            if len(f.fields)>0 {fields=strings.Join(f.fields,", ")}
            fmt.Fprintf(out,"  %02d  [%s] %s\n      fields: %s\n",i+1,f.method,f.action,cliSafeLabel(fields))
        }
    }

    // Technologies
    fmt.Fprintf(out,"\n  TECHNOLOGIES (%d)\n",len(data.Technologies))
    if len(data.Technologies)==0 {
        fmt.Fprintln(out,"  No technologies were fingerprinted.")
    } else {
        techs:=append([]cliTechnology(nil),data.Technologies...)
        sort.SliceStable(techs,func(i,j int)bool{return techs[i].Name<techs[j].Name})
        for _,t:=range techs {
            conf:=cliSafeLabel(t.Confidence)
            fmt.Fprintf(out,"  - %-24s %s\n",cliSafeLabel(t.Name),conf)
            if ev:=cliCleanText(t.Evidence);ev!="" {fmt.Fprintf(out,"      %s\n",cliSafeLabel(ev))}
        }
    }

    // Notable paths — discovered URLs matching sensitive-file patterns. This is
    // surfacing for a human's attention, not a vulnerability claim.
    notable:=cliNotablePaths(endpoints)
    fmt.Fprintf(out,"\n  NOTABLE PATHS (%d)\n",len(notable))
    if len(notable)==0 {
        fmt.Fprintln(out,"  No notable paths were surfaced.")
    } else {
        for _,n:=range notable {fmt.Fprintf(out,"  - %s\n",n)}
        fmt.Fprintln(out,"  (surfaced for review — not assessed as vulnerable)")
    }

    // Cookies observed — names and which security attributes were present. No
    // values, and no judgement about whether a missing attribute is a problem.
    fmt.Fprintf(out,"\n  COOKIES OBSERVED (%d)\n",len(data.CookiesObserved))
    if len(data.CookiesObserved)==0 {
        fmt.Fprintln(out,"  No cookies were set during the crawl.")
    } else {
        cookies:=append([]cliCookie(nil),data.CookiesObserved...)
        sort.SliceStable(cookies,func(i,j int)bool{return cookies[i].Name<cookies[j].Name})
        for _,c:=range cookies {
            attrs:=[]string{}
            if c.HTTPOnly {attrs=append(attrs,"HttpOnly")}
            if c.Secure {attrs=append(attrs,"Secure")}
            if c.SameSite {attrs=append(attrs,"SameSite")}
            present:="none"
            if len(attrs)>0 {present=strings.Join(attrs,", ")}
            tag:="";if c.SessionLike {tag=" [session-like]"}
            fmt.Fprintf(out,"  - %-24s attributes: %s%s\n",cliSafeLabel(c.Name),present,tag)
        }
    }

    // Parameter index
    index:=cliParameterIndex(data)
    fmt.Fprintf(out,"\n  PARAMETER INDEX (%d unique)\n",len(index))
    if len(index)==0 {
        fmt.Fprintln(out,"  No input parameters were observed.")
    } else {
        fmt.Fprintf(out,"  %s\n",strings.Join(index,"  "))
    }
    fmt.Fprintln(out,"\n  Passive observation only. Names and attributes are shown without values; nothing here is an assessment.")
}

// cliNotablePaths surfaces discovered endpoint URLs whose path matches a
// sensitive-file pattern (config, backups, VCS metadata, info/setup pages).
// It is discovery, not assessment: the path is flagged for a human, with no
// claim that it is exposed-in-error or exploitable.
func cliNotablePaths(endpoints []cliSurfaceEndpoint) []string {
    patterns:=[]string{
        // config / secrets / VCS
        "phpinfo","setup.php","install","config",".inc",".dist",".bak",".old",".orig",
        ".swp",".sql",".env",".git",".svn","compose.yml","compose.yaml","docker-compose",
        "dockerfile",".log","backup","adminer","phpmyadmin",".htaccess","web.config",".ini",
        ".pem",".key","id_rsa",".p12",".keystore","credentials",".npmrc",
        // admin / tooling surfaces
        "/admin","swagger","/api-docs","actuator","server-status","/.well-known",
        // data / archive / executable files worth a look
        ".xls",".xlsx",".csv",".exe",".cgi",".zip",".tar",".gz",".rar",".7z",".dmp",".db",
    }
    out:=[]string{}
    seen:=map[string]bool{}
    for _,e:=range endpoints {
        low:=strings.ToLower(e.url)
        for _,p:=range patterns {
            if strings.Contains(low,p) {
                if !seen[e.url] {seen[e.url]=true;out=append(out,e.url)}
                break
            }
        }
    }
    return out
}

// cliCleanNames cleans and drops empty identifier strings, preserving order.
func cliCleanNames(in []string) []string {
    out:=make([]string,0,len(in))
    for _,v:=range in {
        if n:=cliCleanText(v);n!="" {out=append(out,n)}
    }
    return out
}

func cliDerivedHTMLPath(jsonPath string) string {
    return strings.TrimSuffix(jsonPath,filepath.Ext(jsonPath))+"-summary.html"
}

func cliOpenLocalHTML(path string) error {
    abs,err:=filepath.Abs(path);if err!=nil{return err}
    if !strings.EqualFold(filepath.Ext(abs),".html") {
        return errors.New("only local HTML files can be opened")
    }
    st,err:=os.Lstat(abs);if err!=nil{return err}
    if !st.Mode().IsRegular() {return errors.New("HTML report must be a regular file")}
    var cmd *exec.Cmd
    switch runtime.GOOS {
    case "windows":cmd=exec.Command("rundll32.exe","url.dll,FileProtocolHandler",abs)
    case "darwin":cmd=exec.Command("open",abs)
    default:cmd=exec.Command("xdg-open",abs)
    }
    return cmd.Start()
}

// errCLIReturnMainMenu signals an intentional navigation action. It is not a
// scan/report failure and must propagate through nested report browsers.
var errCLIReturnMainMenu = errors.New("return to main menu")

func (m *cliMenu) scanResultsMenu(path string, report cliScanSummary) error {
    m.resultSummary=&report
    defer func(){m.resultSummary=nil}()
    if m.discovery {
        return m.discoveryResultsMenu(path,report)
    }
    for {
        // Print actionable results *before* the menu; avoid repainting them
        // away when returning from a scan.
        if !m.keys && strings.EqualFold(report.Status,"completed") {
            fmt.Fprintln(m.out,"\n  Assessment complete. Review the findings or open the HTML report.")
        }
        n,err:=m.menu("SCAN RESULTS — NEXT ACTION",[]string{
            "View structured findings (severity, status, CWE, OWASP, URL)",
            "View observations",
            "View attack surface (endpoints, forms, technologies)",
            "View assessment summary",
            "Open HTML evidence report",
            "Show saved report paths",
            "Return to main menu",
        },false)
        if err!=nil{return err}
        switch n {
        case 0:return nil
        case 7:return errCLIReturnMainMenu
        case 1:cliPrintStructuredFindings(m.out,report,false)
        case 2:cliPrintStructuredFindings(m.out,report,true)
        case 3:cliPrintAttackSurface(m.out,report)
        case 4:cliPrintScanSummary(m.out,report)
        case 5:
            html:=cliDerivedHTMLPath(path)
            if e:=cliOpenLocalHTML(html);e!=nil {fmt.Fprintf(m.out,"Could not open HTML report: %v\n",e)} else {fmt.Fprintf(m.out,"Opened HTML report: %s\n",html)}
        case 6:
            base:=strings.TrimSuffix(path,filepath.Ext(path))
            fmt.Fprintf(m.out,"  Scan JSON  : %s\n  Summary    : %s-summary.json\n  Markdown   : %s-summary.md\n  HTML       : %s-summary.html\n",path,base,base,base)
        }
        // For keyboard-driven menus, wait for a fresh key before clearing
        // the result screen. In scripted tests, continuation is line-based.
        if n>=1&&n<=6 {
            if m.keys {m.pauseOutput()} else {
                _,e:=m.line("Press Enter to continue: ")
                if e!=nil {return e}
            }
        }
    }
}

// discoveryResultsMenu is the Passive Scan (pure reconnaissance) results screen.
// It leads with the attack-surface map automatically — mapping is the point of a
// passive scan — and offers no findings/assessment actions, because a discovery
// scan produces none. The map is re-viewable and the saved files remain listed.
func (m *cliMenu) discoveryResultsMenu(path string, report cliScanSummary) error {
    // Auto-show the attack-surface map once, up front.
    cliPrintAttackSurface(m.out,report)
    for {
        n,err:=m.menu("PASSIVE RECON — NEXT ACTION",[]string{
            "View attack surface again (endpoints, forms, technologies)",
            "Show saved report paths",
            "Return to main menu",
        },false)
        if err!=nil{return err}
        switch n {
        case 0:return nil
        case 3:return errCLIReturnMainMenu
        case 1:cliPrintAttackSurface(m.out,report)
        case 2:
            // Passive scans are terminal-only: no summary/Markdown/HTML is
            // generated, so only the discovery JSON is listed.
            fmt.Fprintf(m.out,"  Discovery JSON : %s\n  (passive scan is terminal-only; no HTML report is generated)\n",path)
        }
        if n>=1&&n<=2 {
            if m.keys {m.pauseOutput()} else {
                _,e:=m.line("Press Enter to continue: ")
                if e!=nil {return e}
            }
        }
    }
}
