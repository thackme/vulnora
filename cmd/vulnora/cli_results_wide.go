package main

import (
    "fmt"
    "io"
    "os"
    "strconv"
    "strings"
)

// A narrow terminal keeps the existing single-column renderer. Wide consoles
// get a two-column dashboard, capped at 116 columns for readable line lengths.
func cliViewportWidth() int {
    cols:=cliDetectedTerminalWidth()
    if cols<=0 {
        if fallback,err:=strconv.Atoi(os.Getenv("COLUMNS"));err==nil{cols=fallback}
    }
    if cols<62{return 62}
    if cols>116{return 116}
    return cols
}

func cliRenderResponsiveResults(out io.Writer, report cliScanSummary, choices []string, selected, width int) {
    if width<94 {
        cliRenderResultWorkspace(out,report,choices,selected)
        return
    }
    if width>116 {width=116}
    cliRenderWideResults(out,report,choices,selected,width)
}

// cliRenderReconResults is the Passive Scan (discovery) dashboard: a themed
// two-column recon summary (surface counts + a preview of the attack surface)
// beside the next-action menu. Narrow terminals fall back to the plain menu.
func cliRenderReconResults(out io.Writer, report cliScanSummary, choices []string, selected, width int) {
    if width>116 {width=116}
    colored:=cliColorsEnabled()
    paint:=func(s,code string)string{if !colored{return s};return "\x1b["+code+"m"+s+"\x1b[0m"}
    cyan:=func(s string)string{return paint(s,cliAccentSGR)}
    sel:=func(s string)string{return paint(s,cliSelectedSGR)}
    dim:=func(s string)string{return paint(s,"90")}
    rule:=strings.Repeat("-",width)
    left:=(width-3)/2
    right:=width-3-left

    endpoints:=cliMergeEndpoints(report.Endpoints)
    forms:=cliMergeForms(report.Forms)
    params:=cliParameterIndex(report)
    notable:=cliNotablePaths(endpoints)

    fmt.Fprintln(out,cyan("VULNORA")+"  "+dim("PASSIVE RECONNAISSANCE  /  ATTACK SURFACE"))
    fmt.Fprintln(out,dim(rule))
    fmt.Fprintln(out,"TARGET     "+cliThemeClip(cliSafeFindingURL(report.Target),width-11))
    fmt.Fprintln(out,"MODE       "+cyan("Passive")+dim("  (crawl and map only — no assessment, no findings)"))
    fmt.Fprintln(out,dim(rule))
    fmt.Fprintf(out,"ENDPOINTS  %-5d  FORMS  %-5d  TECHNOLOGIES  %-5d\n",len(endpoints),len(forms),len(report.Technologies))
    fmt.Fprintf(out,"PARAMS     %-5d  COOKIES %-4d  NOTABLE PATHS %-5d\n",len(params),len(report.CookiesObserved),len(notable))
    fmt.Fprintln(out,dim(rule))
    fmt.Fprintln(out,cyan(cliThemeColumns("ATTACK SURFACE (preview)","NEXT ACTION",left,right)))
    fmt.Fprintln(out,dim(cliThemeColumns(strings.Repeat("-",left),strings.Repeat("-",right),left,right)))

    info:=[]string{}
    for i,e:=range endpoints {
        if i>=6 {info=append(info,fmt.Sprintf("+%d more endpoints",len(endpoints)-6));break}
        p:="";if len(e.params)>0{p="  ?"+strings.Join(e.params,",")}
        info=append(info,cliThemeClip(cliBrowserTarget(e.url)+p,left))
    }
    if len(endpoints)==0 {info=append(info,"No endpoints discovered.")}
    if len(report.Technologies)>0 {
        info=append(info,"")
        for i,t:=range report.Technologies {
            if i>=3{break}
            info=append(info,cliThemeClip("tech: "+cliSafeLabel(t.Name),left))
        }
    }

    rows:=len(choices)
    if len(info)>rows{rows=len(info)}
    for i:=0;i<rows;i++ {
        a,b:="",""
        if i<len(info){a=info[i]}
        if i<len(choices){
            prefix:="  ";if i==selected{prefix="> "}
            b=fmt.Sprintf("%s%d %s",prefix,i+1,choices[i])
        }
        row:=cliThemeColumns(a,b,left,right)
        if i==selected {row=row[:left+3]+sel(row[left+3:])}
        fmt.Fprintln(out,row)
    }
    fmt.Fprintln(out,dim(rule))
    fmt.Fprintln(out,dim("[Up/Down] Navigate   [Enter] Select   [Esc] Back   [0] Exit"))
}

func cliRenderWideResults(out io.Writer,report cliScanSummary,choices []string,selected,width int) {
    colored:=cliColorsEnabled()
    paint:=func(s,code string)string{
        if !colored{return s}
        return "\x1b["+code+"m"+s+"\x1b[0m"
    }
    cyan:=func(s string)string{return paint(s,cliAccentSGR)}
    sel:=func(s string)string{return paint(s,cliSelectedSGR)}
    dim:=func(s string)string{return paint(s,"90")}
    warning:=func(s string)string{return paint(s,"1;33")}
    rule:=strings.Repeat("-",width)
    left:=(width-3)/2
    right:=width-3-left
    fmt.Fprintln(out,cyan("VULNORA")+"  "+dim("SECURITY ASSESSMENT  /  RESULTS"))
    fmt.Fprintln(out,dim(rule))
    fmt.Fprintln(out,"TARGET     "+cliThemeClip(cliSafeFindingURL(report.Target),width-11))
    status:=strings.ToLower(strings.TrimSpace(report.Status))
    if status=="" {status="unknown"}
    label:=strings.ToUpper(cliThemeClip(status,20))
    if status!="completed"{label=warning(label)}else{label=cyan(label)}
    fmt.Fprintln(out,"STATUS     "+label)
    fmt.Fprintln(out,dim(rule))
    fmt.Fprintf(out,"FINDINGS   %-5d  OBSERVATIONS   %-5d  REQUESTS   %-5d  PAGES   %d\n",
        len(report.Findings),len(report.Observations),report.Stats.Requests,report.Stats.Pages)
    fmt.Fprintf(out,"WORKFLOWS  %d executed / %d skipped\n",report.Stats.Executed,report.Stats.Skipped)
    fmt.Fprintln(out,dim(rule))
    headings:=cliThemeColumns("ASSESSMENT SUMMARY","NEXT ACTION",left,right)
    fmt.Fprintln(out,cyan(headings))
    fmt.Fprintln(out,dim(cliThemeColumns(strings.Repeat("-",left),strings.Repeat("-",right),left,right)))
    info:=[]string{}
    if status!="completed" {
        info=append(info,"ASSESSMENT INCOMPLETE",
            "No findings does not establish security.",
            "The scan stopped before completing.",
            "Review the saved report and diagnostics.")
    }else{
        counts:=map[string]int{}
        for _,f:=range report.Findings{counts[strings.ToLower(f.Severity)]++}
        info=append(info,fmt.Sprintf("Severity: C %d / H %d / M %d / L %d / I %d",
            counts["critical"],counts["high"],counts["medium"],counts["low"],counts["info"]))
        if len(report.Findings)==0 {info=append(info,"No findings recorded by this assessment.")}
        limit:=len(report.Findings)
        if limit>7{limit=7}
        for i:=0;i<limit;i++ {
            f:=report.Findings[i]
            info=append(info,fmt.Sprintf("%02d  %-8s %s",i+1,
                cliThemeClip(strings.ToUpper(cliSafeLabel(f.Severity)),8),
                cliThemeClip(cliSafeLabel(f.Name),left-15)))
        }
        if len(report.Findings)>limit{info=append(info,fmt.Sprintf("+%d additional findings",len(report.Findings)-limit))}
    }
    rows:=len(choices)
    if len(info)>rows{rows=len(info)}
    for i:=0;i<rows;i++ {
        a,b:="",""
        if i<len(info){a=info[i]}
        if i<len(choices){
            prefix:="  "
            if i==selected{prefix="> "}
            b=fmt.Sprintf("%s%d %s",prefix,i+1,choices[i])
        }
        row:=cliThemeColumns(a,b,left,right)
        if i==selected {
            // Highlight only the menu column; never count ANSI bytes as cells.
            row=row[:left+3]+sel(row[left+3:])
        }else if status!="completed" && i==0 {
            row=warning(row[:left])+row[left:]
        }
        fmt.Fprintln(out,row)
    }
    fmt.Fprintln(out,dim(rule))
    fmt.Fprintln(out,dim("[Up/Down] Navigate   [Enter] Select   [Esc] Back   [0] Exit"))
}
