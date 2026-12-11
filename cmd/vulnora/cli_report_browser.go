package main

import (
    "bytes"
    "fmt"
    "errors"
    "io"
    "net/url"
    "strconv"
    "io/fs"
    "os"
    "path/filepath"
    "sort"
    "strings"
    "time"
)

type cliSavedReport struct {
    path string
    name string
    modified time.Time
    summary cliScanSummary
}

// Report discovery is bounded to the selected root and its immediate scan
// subdirectories. It never follows directory symlinks or mistakes evidence
// summary JSON for the primary scan JSON.
func cliDiscoverReports(root string) ([]cliSavedReport, error) {
    entries, err := os.ReadDir(root)
    if os.IsNotExist(err) { return nil, nil }
    if err != nil { return nil, err }
    out := make([]cliSavedReport, 0)
    const maxCandidates = 500
    add := func(path string) {
        if len(out) >= maxCandidates { return }
        info, err := os.Lstat(path)
        if err != nil || !info.Mode().IsRegular() || info.Size() > 16*1024*1024 { return }
        summary, err := cliLoadScanSummary(path)
        if err != nil { return }
        out = append(out, cliSavedReport{
            path: path, name: filepath.Base(filepath.Dir(path)),
            modified: info.ModTime(), summary: summary,
        })
    }
    for _, entry := range entries {
        if len(out) >= maxCandidates { break }
        if entry.Type()&fs.ModeSymlink != 0 { continue }
        name := entry.Name()
        if entry.IsDir() {
            add(filepath.Join(root, name, "scan.json"))
            continue
        }
        lower := strings.ToLower(name)
        if !strings.HasSuffix(lower, ".json") || strings.HasSuffix(lower, "-summary.json") || lower == "summary.json" { continue }
        add(filepath.Join(root, name))
    }
    sort.SliceStable(out, func(i,j int) bool {
        if out[i].modified.Equal(out[j].modified) { return out[i].path < out[j].path }
        return out[i].modified.After(out[j].modified)
    })
    return out, nil
}

func (m *cliMenu) reportRoot() (string,error) {
    if m.cfg.outputDir != "" && m.cfg.outputDir != "." {
        return m.cfg.outputDir,nil
    }
    return interactiveReportDir()
}

func (m *cliMenu) openSavedScan(path string) error {
    summary,err:=cliLoadScanSummary(path)
    if err!=nil{return err}
    m.lastReport=path
    // A saved passive (discovery-only) report opens in the same terminal recon
    // view it was scanned with — never the findings/HTML assessment flow.
    prev:=m.discovery
    m.discovery=summary.DiscoveryOnly
    defer func(){m.discovery=prev}()
    return m.scanResultsMenu(path,summary)
}

// The table uses a fixed-width, clipped target column so long URLs cannot
// shift the status and findings columns in narrower terminals.
func cliBrowserClip(value string, max int) string {
    if max <= 0 { return "" }
    value=cliSafeLabel(value)
    chars:=[]rune(value)
    if len(chars)<=max{return value}
    if max<=3{return string(chars[:max])}
    return string(chars[:max-3])+"..."
}

func cliBrowserTarget(raw string) string {
    u,err:=url.Parse(raw)
    if err!=nil||u.Host=="" {return cliSafeLabel(raw)}
    u.User=nil;u.RawQuery="";u.Fragment=""
    return cliSafeLabel(u.Host+u.EscapedPath())
}

func cliFilterReports(reports []cliSavedReport, query string) []cliSavedReport {
    query=strings.ToLower(strings.TrimSpace(query))
    if query=="" {return reports}
    out:=make([]cliSavedReport,0,len(reports))
    for _,r:=range reports {
        searchable:=strings.ToLower(cliBrowserTarget(r.summary.Target)+" "+r.modified.Format("2006-01-02 15:04")+" "+r.summary.Status+" "+r.name)
        if strings.Contains(searchable,query){out=append(out,r)}
    }
    return out
}

// cliReportModeLabel is the short Passive/Active tag for the report table, so a
// passive discovery scan (always 0 findings by design) is not mistaken for an
// empty assessment.
func cliReportModeLabel(s cliScanSummary) string {
    if s.DiscoveryOnly {return "Passive"}
    return "Active"
}

func cliReportModeDescription(s cliScanSummary) string {
    if s.DiscoveryOnly {return "Passive  (reconnaissance — crawl and map only, no assessment)"}
    return "Active  (assessment — findings and exploitability)"
}

func cliPrintReportTable(out io.Writer,reports []cliSavedReport,page,selected int,query string,tty bool) {
    const pageSize=10
    const width=76
    pages:=(len(reports)+pageSize-1)/pageSize
    if pages==0{pages=1}
    if page>=pages{page=pages-1}
    if page<0{page=0}
    start:=page*pageSize
    end:=start+pageSize
    if end>len(reports){end=len(reports)}
    if tty {
        // Build the frame off-screen and paint it in place (no flicker).
        screen:=out
        var frame bytes.Buffer
        out=&frame
        defer func(){cliWriteFrame(screen,frame.Bytes())}()
    }
    colored:=tty&&cliColorsEnabled()
    cyan:=func(value string)string{if !colored{return value};return "\x1b["+cliAccentSGR+"m"+value+"\x1b[0m"}
    sel:=func(value string)string{if !colored{return value};return "\x1b["+cliSelectedSGR+"m"+value+"\x1b[0m"}
    dim:=func(value string)string{if !colored{return value};return "\x1b[90m"+value+"\x1b[0m"}
    rule:=strings.Repeat("-",width)
    fmt.Fprintln(out,cyan("VULNORA")+"  "+dim("SECURITY ASSESSMENT"))
    fmt.Fprintln(out,dim(rule))
    fmt.Fprintf(out,"REPORTS  /  SAVED ASSESSMENTS             %d total  |  page %d/%d\n",len(reports),page+1,pages)
    if query!="" {fmt.Fprintf(out,"FILTER   %s\n",cliBrowserClip(query,width-9))}
    fmt.Fprintln(out,dim(rule))
    fmt.Fprintf(out,"  %-3s %-25s %-16s %-9s %-7s %4s\n","#","TARGET","DATE / TIME","STATUS","MODE","FIND")
    fmt.Fprintln(out,dim(rule))
    for i:=start;i<end;i++ {
        r:=reports[i]
        marker:=" "
        if i==selected{marker=">"}
        row:=fmt.Sprintf("%s %2d  %-25s %-16s %-9s %-7s %4d",
            marker,i-start+1,cliBrowserClip(cliBrowserTarget(r.summary.Target),25),
            r.modified.Format("2006-01-02 15:04"),cliBrowserClip(r.summary.Status,9),
            cliReportModeLabel(r.summary),len(r.summary.Findings))
        if i==selected {fmt.Fprintln(out,sel(row))}else{fmt.Fprintln(out,row)}
    }
    if end==start {fmt.Fprintln(out,"No matching reports. Press / to change the search filter.")}
    fmt.Fprintln(out,dim(rule))
    if selected>=0&&selected<len(reports) {
        r:=reports[selected]
        fmt.Fprintln(out,cyan("SELECTED ASSESSMENT"))
        fmt.Fprintln(out,"TARGET     "+cliBrowserClip(cliBrowserTarget(r.summary.Target),width-11))
        fmt.Fprintf(out,"MODE       %s\n",cliReportModeDescription(r.summary))
        if r.summary.DiscoveryOnly {
            endpoints:=cliMergeEndpoints(r.summary.Endpoints)
            fmt.Fprintf(out,"STATUS     %s    ENDPOINTS  %d    FORMS  %d    COOKIES  %d\n",
                cliBrowserClip(r.summary.Status,13),len(endpoints),len(cliMergeForms(r.summary.Forms)),len(r.summary.CookiesObserved))
        } else {
            fmt.Fprintf(out,"STATUS     %s    FINDINGS  %d    OBSERVATIONS  %d\n",
                cliBrowserClip(r.summary.Status,13),len(r.summary.Findings),len(r.summary.Observations))
            fmt.Fprintf(out,"WORKFLOWS  %d executed / %d skipped\n",r.summary.Stats.Executed,r.summary.Stats.Skipped)
        }
    }
    fmt.Fprintln(out)
    fmt.Fprintln(out,dim("[Up/Down] Select  [Enter] Open  [Left/Right] Pages  [/] Search  [Esc] Back"))
    if !tty {fmt.Fprintln(out,"Number shortcut (1-10), n/p pages, 0 back")}
}

func (m *cliMenu) browseSavedReports(root string) error {
    page:=0
    selected:=0
    query:=""
    typed:=""   // accumulates digits of a multi-digit row number (TTY only)
    const pageSize=10
    for {
        all,err:=cliDiscoverReports(root)
        if err!=nil{return err}
        if len(all)==0 {
            fmt.Fprintf(m.out,"No saved scan reports found in %s\n",root)
            m.pauseOutput()
            return nil
        }
        reports:=cliFilterReports(all,query)
        pages:=(len(reports)+pageSize-1)/pageSize
        if pages==0{pages=1}
        if page>=pages {page=pages-1}
        if page<0 {page=0}
        start:=page*pageSize
        end:=start+pageSize
        if end>len(reports){end=len(reports)}
        if selected<start||selected>=end {selected=start}
        if len(reports)==0{selected=-1}
        cliPrintReportTable(m.out,reports,page,selected,query,m.keys)
        var key string
        if m.keys {key,err=cliConsoleKey()}else{key,err=m.line("Choose: ")}
        if err!=nil{return err}
        key=strings.TrimSpace(key)
        // TTY numeric selection: a digit only moves the highlight; the row opens
        // on Enter. This way a two-digit row (e.g. 10) is not opened by its first
        // digit. Scripted/non-TTY input still opens immediately on a whole number.
        if m.keys && len(key)==1 && key[0]>='0' && key[0]<='9' {
            if n,e:=strconv.Atoi(typed+key);e==nil&&n>=1&&n<=end-start {
                typed+=key
                selected=start+n-1
                continue
            }
            if n,e:=strconv.Atoi(key);e==nil&&n>=1&&n<=end-start {
                typed=key
                selected=start+n-1
                continue
            }
            if key=="0"&&typed=="" {return nil}
            typed=""
            continue
        }
        typed=""
        switch strings.ToLower(key) {
        case "esc","0","q":return nil
        case "up","k":
            if selected>start{selected--}else if page>0 {page--;selected=page*pageSize+pageSize-1;if selected>=len(reports){selected=len(reports)-1}}
        case "down","j":
            if selected>=0&&selected<end-1{selected++}else if page+1<pages{page++;selected=page*pageSize}
        case "left","p":
            if page>0 {page--;selected=page*pageSize}
        case "right","n":
            if page+1<pages{page++;selected=page*pageSize}
        case "r":continue
        case "/":
            raw,e:=m.ask("Search by target, date, status or folder (blank for all)","")
            if e!=nil{return e}
            query=raw;page=0;selected=0
        case "enter","":
            if selected>=0&&selected<len(reports) {
                if e:=m.openSavedScan(reports[selected].path);e!=nil {
                    if errors.Is(e,errCLIReturnMainMenu){return e}
                    fmt.Fprintf(m.out,"Cannot display saved report: %v\n",e)
                    m.pauseOutput()
                }
            }
        default:
            n,e:=strconv.Atoi(key)
            if e==nil&&n>=1&&n<=end-start{
                selected=start+n-1
                if e=m.openSavedScan(reports[selected].path);e!=nil {
                    if errors.Is(e,errCLIReturnMainMenu){return e}
                    fmt.Fprintf(m.out,"Cannot display saved report: %v\n",e)
                    m.pauseOutput()
                }
            }
        }
    }
}

func (m *cliMenu) reportBrowser() error {
    for {
        n,err:=m.menu("REPORTS",[]string{
            "Browse Saved Reports",
            "View Latest Report",
            "Open Report from Another Location",
            "Reports Directory",
        },false)
        if err!=nil||n==0{return err}
        root,e:=m.reportRoot()
        if e!=nil{return e}
        switch n {
        case 1:
            if e=m.browseSavedReports(root);e!=nil {
                if errors.Is(e,errCLIReturnMainMenu){return e}
                fmt.Fprintf(m.out,"Report browser: %v\n",e)
                m.pauseOutput()
            }
        case 2:
            reports,err:=cliDiscoverReports(root)
            if err!=nil {fmt.Fprintln(m.out,"Report discovery:",err);m.pauseOutput();continue}
            if len(reports)==0 {fmt.Fprintln(m.out,"No saved scan reports found.");m.pauseOutput();continue}
            if err=m.openSavedScan(reports[0].path);err!=nil {
                if errors.Is(err,errCLIReturnMainMenu){return err}
                fmt.Fprintln(m.out,"Unable to open latest report:",err);m.pauseOutput()
            }
        case 3:
            input,err:=m.ask("Existing scan JSON path","")
            if err!=nil{return err}
            if err=m.openSavedScan(input);err!=nil {
                if errors.Is(err,errCLIReturnMainMenu){return err}
                fmt.Fprintln(m.out,"Unable to load report:",err);m.pauseOutput()
            }
        case 4:
            fmt.Fprintf(m.out,"Reports directory: %s\n",root)
            m.pauseOutput()
        }
    }
}
