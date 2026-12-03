package main

import (
    "fmt"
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

func (m *cliMenu) browseSavedReports(root string) error {
    page:=0
    const pageSize=10
    for {
        reports,err:=cliDiscoverReports(root)
        if err!=nil{return err}
        if len(reports)==0 {
            fmt.Fprintf(m.out,"No saved scan reports found in %s\n",root)
            m.pauseOutput()
            return nil
        }
        pages:=(len(reports)+pageSize-1)/pageSize
        if page>=pages{page=pages-1}
        if page<0{page=0}
        start:=page*pageSize
        end:=start+pageSize
        if end>len(reports){end=len(reports)}
        choices:=make([]string,0,pageSize+3)
        for _,report:=range reports[start:end] {
            target:=cliSafeFindingURL(report.summary.Target)
            if len(target)>55{target=target[:55]+"..."}
            choices=append(choices,fmt.Sprintf("%s | %s | %s | %d findings",
                report.modified.Format("2006-01-02 15:04"),
                target,
                cliSafeLabel(report.summary.Status),
                len(report.summary.Findings)))
        }
        // Explicit navigation entries keep ordinary arrow/number support.
        nextIndex:=0
        prevIndex:=0
        refreshIndex:=0
        if page+1<pages {nextIndex=len(choices)+1;choices=append(choices,"Next page")}
        if page>0 {prevIndex=len(choices)+1;choices=append(choices,"Previous page")}
        refreshIndex=len(choices)+1
        choices=append(choices,"Refresh listing")
        n,err:=m.menu(fmt.Sprintf("SAVED REPORTS (%d total, page %d/%d)",len(reports),page+1,pages),choices,false)
        if err!=nil||n==0{return err}
        switch {
        case n==nextIndex && nextIndex!=0:page++
        case n==prevIndex && prevIndex!=0:page--
        case n==refreshIndex:continue
        case n>=1&&n<=end-start:
            if err=m.openSavedScan(reports[start+n-1].path);err!=nil {
                fmt.Fprintf(m.out,"Cannot display saved report: %v\n",err)
                m.pauseOutput()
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
                fmt.Fprintf(m.out,"Report browser: %v\n",e)
                m.pauseOutput()
            }
        case 2:
            reports,err:=cliDiscoverReports(root)
            if err!=nil {fmt.Fprintln(m.out,"Report discovery:",err);m.pauseOutput();continue}
            if len(reports)==0 {fmt.Fprintln(m.out,"No saved scan reports found.");m.pauseOutput();continue}
            if err=m.openSavedScan(reports[0].path);err!=nil {
                fmt.Fprintln(m.out,"Unable to open latest report:",err);m.pauseOutput()
            }
        case 3:
            input,err:=m.ask("Existing scan JSON path","")
            if err!=nil{return err}
            if err=m.openSavedScan(input);err!=nil {
                fmt.Fprintln(m.out,"Unable to load report:",err);m.pauseOutput()
            }
        case 4:
            fmt.Fprintf(m.out,"Reports directory: %s\n",root)
            m.pauseOutput()
        }
    }
}
