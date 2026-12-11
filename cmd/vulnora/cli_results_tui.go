package main

import (
    "fmt"
    "io"
    "strconv"
    "strings"
)

// cliRenderResultWorkspace presents the report's actual status before its
// findings. An incomplete scan must never look like a clean security result.
func cliRenderResultWorkspace(out io.Writer, report cliScanSummary, choices []string, selected int) {
    const width = 62
    color := cliColorsEnabled()
    accent:=func(s string) string {if !color{return s};return "\x1b["+cliAccentSGR+"m"+s+"\x1b[0m"}
    sel:=func(s string) string {if !color{return s};return "\x1b["+cliSelectedSGR+"m"+s+"\x1b[0m"}
    dim:=func(s string) string {if !color{return s};return "\x1b[90m"+s+"\x1b[0m"}
    warn:=func(s string) string {if !color{return s};return "\x1b[1;33m"+s+"\x1b[0m"}
    line:=strings.Repeat("-",width)
    fmt.Fprintln(out,accent("VULNORA")+"  "+dim("SECURITY ASSESSMENT"))
    fmt.Fprintln(out,dim(line))
    fmt.Fprintln(out,"ASSESSMENT  /  RESULTS")
    fmt.Fprintf(out,"TARGET     %s\n",cliThemeClip(cliSafeFindingURL(report.Target),width-11))
    status:=strings.ToLower(strings.TrimSpace(report.Status))
    if status=="" {status="unknown"}
    label:=strings.ToUpper(cliThemeClip(status,20))
    if status!="completed" {label=warn(label)}else{label=accent(label)}
    fmt.Fprintln(out,"STATUS     "+label)
    fmt.Fprintln(out,dim(line))
    fmt.Fprintf(out,"FINDINGS   %-5d  OBSERVATIONS  %d\n",len(report.Findings),len(report.Observations))
    fmt.Fprintf(out,"REQUESTS   %-5d  PAGES         %d\n",report.Stats.Requests,report.Stats.Pages)
    fmt.Fprintf(out,"WORKFLOWS  %d executed  /  %d skipped\n",report.Stats.Executed,report.Stats.Skipped)
    if status!="completed" {
        fmt.Fprintln(out)
        fmt.Fprintln(out,warn("ASSESSMENT INCOMPLETE"))
        fmt.Fprintln(out,"No findings does not establish that the target is secure.")
        fmt.Fprintln(out,"Review the scan report and failure diagnostics.")
    }else{
        fmt.Fprintln(out)
        counts:=map[string]int{}
        for _,f:=range report.Findings {counts[strings.ToLower(f.Severity)]++}
        fmt.Fprintf(out,"SEVERITY   Critical %d  High %d  Medium %d  Low %d  Info %d\n",
            counts["critical"],counts["high"],counts["medium"],counts["low"],counts["info"])
        fmt.Fprintln(out)
        fmt.Fprintln(out,accent("FINDING PREVIEW"))
        if len(report.Findings)==0 {
            fmt.Fprintln(out,"No findings recorded by this completed assessment.")
        }else{
            n:=len(report.Findings)
            if n>4 {n=4}
            for i:=0;i<n;i++ {
                f:=report.Findings[i]
                fmt.Fprintf(out,"  %02d  %-8s %s\n",i+1,
                    cliThemeClip(strings.ToUpper(cliSafeLabel(f.Severity)),8),
                    cliThemeClip(cliSafeLabel(f.Name),width-16))
            }
            if len(report.Findings)>n{fmt.Fprintf(out,"  +%d more; open structured findings.\n",len(report.Findings)-n)}
        }
    }
    fmt.Fprintln(out)
    fmt.Fprintln(out,dim(line))
    fmt.Fprintln(out,accent("NEXT ACTION"))
    for i,entry:=range choices {
        marker:="  "
        if i==selected {marker="> "}
        item:=fmt.Sprintf("%s%d  %s",marker,i+1,cliThemeClip(entry,width-6))
        if i==selected {fmt.Fprintln(out,sel(item))}else{fmt.Fprintln(out,item)}
    }
    fmt.Fprintln(out,dim(line))
    fmt.Fprintln(out,dim("[Up/Down] Navigate  [Enter] Select  [Esc] Back  [0] Exit"))
}

// cliRenderScanLaunch keeps the scanning phase visually consistent with the
// home and results views, without making unsupported progress estimates.
func cliRenderScanLaunch(out io.Writer, target, mode, categories, reportPath string, limits interactiveLimits) {
    const width=62
    rule:=strings.Repeat("-",width)
    fmt.Fprintln(out,"\nVULNORA  /  SECURITY ASSESSMENT")
    fmt.Fprintln(out,rule)
    fmt.Fprintln(out,"ASSESSMENT  /  RUNNING")
    fmt.Fprintln(out,"TARGET     "+cliThemeClip(cliSafeFindingURL(target),width-11))
    fmt.Fprintln(out,"MODE       "+cliThemeClip(mode,width-11))
    if categories!="" {fmt.Fprintln(out,"WORKFLOWS  "+cliThemeClip(categories,width-11))}
    fmt.Fprintf(out,"LIMITS     %s pages / %s requests / %s active / %ds\n",
        cliLimitLabel(limits.Pages),cliLimitLabel(limits.Requests),cliLimitLabel(limits.Active),limits.Timeout)
    fmt.Fprintln(out,rule)
    fmt.Fprintln(out,"The assessment is running. Results will load from saved JSON.")
    fmt.Fprintln(out,"REPORT     "+cliThemeClip(reportPath,width-11))
}

// cliLimitLabel renders a page, request or active limit; 0 means unlimited.
func cliLimitLabel(n int) string {
    if n==0 {return "unlimited"}
    return strconv.Itoa(n)
}
