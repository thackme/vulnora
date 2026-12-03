package main

import (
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

func cliPrintReportTable(out io.Writer,reports []cliSavedReport,page,selected int,query string,tty bool) {
    const pageSize=10
    pages:=(len(reports)+pageSize-1)/pageSize
    if pages==0{pages=1}
    if page>=pages{page=pages-1}
    if page<0{page=0}
    start:=page*pageSize
    end:=start+pageSize
    if end>len(reports){end=len(reports)}
    if tty {fmt.Fprint(out,"\x1b[2J\x1b[H")}
    fmt.Fprintf(out,"  VULNORA / SAVED REPORTS                         %d reports  |  page %d/%d\n",len(reports),page+1,pages)
    if query!="" {fmt.Fprintf(out,"  Filter: %s\n",cliBrowserClip(query,60))}
    fmt.Fprintln(out,"  "+strings.Repeat("─",88))
    fmt.Fprintf(out,"  %-3s  %-35s  %-16s  %-10s %8s\n","#","TARGET","DATE / TIME","STATUS","FINDINGS")
    fmt.Fprintln(out,"  "+strings.Repeat("─",88))
    for i:=start;i<end;i++ {
        r:=reports[i]
        marker:=" "
        if i==selected{marker=">"}
        line:=fmt.Sprintf("%s %2d  %-35s  %-16s  %-10s %8d",
            marker,i-start+1,cliBrowserClip(cliBrowserTarget(r.summary.Target),35),
            r.modified.Format("2006-01-02 15:04"),cliBrowserClip(r.summary.Status,10),len(r.summary.Findings))
        if tty&&i==selected {fmt.Fprintf(out,"\x1b[48;5;24m\x1b[97;1m%s\x1b[0m\n",line)}else{fmt.Fprintln(out,line)}
    }
    if end==start {fmt.Fprintln(out,"  No matching reports. Press / to change filter.")}
    fmt.Fprintln(out,"  "+strings.Repeat("─",88))
    if selected>=0&&selected<len(reports){
        chosen:=reports[selected]
        fmt.Fprintf(out,"  SELECTED  %s  |  %s\n",cliBrowserClip(cliBrowserTarget(chosen.summary.Target),58),cliSafeLabel(chosen.summary.Status))
        fmt.Fprintf(out,"  Scanned: %s   Findings: %d   Observations: %d\n",
            chosen.modified.Format("2006-01-02 15:04"),len(chosen.summary.Findings),len(chosen.summary.Observations))
        fmt.Fprintf(out,"  Workflows: %d executed / %d skipped\n",chosen.summary.Stats.Executed,chosen.summary.Stats.Skipped)
    }
    fmt.Fprintln(out,"\n  ↑ ↓ Select   Enter Open   ← → Pages   / Search   R Refresh   Esc Back")
    if !tty {fmt.Fprintln(out,"  Number shortcut (1-10), n/p pages, 0 back")}
}

func (m *cliMenu) browseSavedReports(root string) error {
    page:=0
    selected:=0
    query:=""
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
