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
type cliScanSummary struct {
    Target string `json:"target"`
    Status string `json:"status"`
    Stats cliScanStats `json:"stats"`
    Findings []cliFinding `json:"findings"`
    Observations []cliFinding `json:"observations"`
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

// A successful scan keeps its results visible until the operator explicitly
// chooses to return. If a mocked dispatcher did not produce a report, the
// legacy scripted test path remains unchanged.
func (m *cliMenu) completedScan(args []string) error {
    output:=""
    for i:=0;i+1<len(args);i++ {if args[i]=="-output"{output=args[i+1]}}
    if err:=m.dispatch(args);err!=nil {
        fmt.Fprintf(m.out,"\nScan failed: %v\n",err)
        return err
    }
    if output=="" {return nil}
    report,err:=cliLoadScanSummary(output)
    if err!=nil {
        // Never silently go back to New Scan when the report is missing or
        // invalid. The underlying scanner may still have printed diagnostics.
        fmt.Fprintf(m.out,"\nScan command ended, but the report could not be displayed: %v\n",err)
        fmt.Fprintf(m.out,"Requested report: %s\n",output)
        return nil
    }
    m.lastReport=output
    cliPrintScanSummary(m.out,report)
    return m.scanResultsMenu(output,report)
}

// errCLIReturnMainMenu signals an intentional navigation action. It is not a
// scan/report failure and must propagate through nested report browsers.
var errCLIReturnMainMenu = errors.New("return to main menu")

func (m *cliMenu) scanResultsMenu(path string, report cliScanSummary) error {
    m.resultSummary=&report
    defer func(){m.resultSummary=nil}()
    for {
        // Print actionable results *before* the menu; avoid repainting them
        // away when returning from a scan.
        if !m.keys && strings.EqualFold(report.Status,"completed") {
            fmt.Fprintln(m.out,"\n  Assessment complete. Review the findings or open the HTML report.")
        }
        n,err:=m.menu("SCAN RESULTS — NEXT ACTION",[]string{
            "View structured findings (severity, status, CWE, OWASP, URL)",
            "View observations",
            "View assessment summary",
            "Open HTML evidence report",
            "Show saved report paths",
            "Return to main menu",
        },false)
        if err!=nil{return err}
        switch n {
        case 0:return nil
        case 6:return errCLIReturnMainMenu
        case 1:cliPrintStructuredFindings(m.out,report,false)
        case 2:cliPrintStructuredFindings(m.out,report,true)
        case 3:cliPrintScanSummary(m.out,report)
        case 4:
            html:=cliDerivedHTMLPath(path)
            if e:=cliOpenLocalHTML(html);e!=nil {fmt.Fprintf(m.out,"Could not open HTML report: %v\n",e)} else {fmt.Fprintf(m.out,"Opened HTML report: %s\n",html)}
        case 5:
            base:=strings.TrimSuffix(path,filepath.Ext(path))
            fmt.Fprintf(m.out,"  Scan JSON  : %s\n  Summary    : %s-summary.json\n  Markdown   : %s-summary.md\n  HTML       : %s-summary.html\n",path,base,base,base)
        }
        // For keyboard-driven menus, wait for a fresh key before clearing
        // the result screen. In scripted tests, continuation is line-based.
        if n>=1&&n<=5 {
            if m.keys {m.pauseOutput()} else {
                _,e:=m.line("Press Enter to continue: ")
                if e!=nil {return e}
            }
        }
    }
}
