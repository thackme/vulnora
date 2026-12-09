package main

import (
    "os"
    "bytes"
    "strings"
    "path/filepath"
    "testing"
    "time"
)

func TestCLIDiscoverReportsFindsTimestampFoldersAndExcludesSummaries(t *testing.T) {
    root:=t.TempDir()
    older:=filepath.Join(root,"scan-older")
    newer:=filepath.Join(root,"scan-newer")
    for _,dir:=range []string{older,newer} {
        if err:=os.MkdirAll(dir,0700);err!=nil{t.Fatal(err)}
    }
    for _,p:=range []string{filepath.Join(older,"scan.json"),filepath.Join(newer,"scan.json")} {
        if err:=os.WriteFile(p,[]byte(`{"target":"http://127.0.0.1:8080/","status":"completed","findings":[{"name":"Example"}]}`),0600);err!=nil{t.Fatal(err)}
    }
    if err:=os.WriteFile(filepath.Join(newer,"scan-summary.json"),[]byte(`{"target":"not-a-scan","status":"completed"}`),0600);err!=nil{t.Fatal(err)}
    if err:=os.WriteFile(filepath.Join(root,"broken.json"),[]byte("{invalid"),0600);err!=nil{t.Fatal(err)}
    // The test must be independent of filesystem timestamp granularity.
    if err:=os.Chtimes(filepath.Join(older,"scan.json"),time.Now().Add(-time.Hour),time.Now().Add(-time.Hour));err!=nil{t.Fatal(err)}
    reports,err:=cliDiscoverReports(root)
    if err!=nil{t.Fatal(err)}
    if len(reports)!=2{t.Fatalf("expected 2 scans, got %d",len(reports))}
    if reports[0].path!=filepath.Join(newer,"scan.json"){t.Fatalf("newest report not first: %+v",reports)}
    if len(reports[0].summary.Findings)!=1{t.Fatal("findings not loaded from JSON")}
}
func TestCLIDiscoverReportsEmptyDirectory(t *testing.T) {
    reports,err:=cliDiscoverReports(filepath.Join(t.TempDir(),"nonexistent"))
    if err!=nil||len(reports)!=0{t.Fatalf("reports=%v err=%v",reports,err)}
}

func TestCLIReportTableAlignedAndPreviewed(t *testing.T) {
    reports:=[]cliSavedReport{
        {path:"scan-1/scan.json",modified:time.Date(2026,12,3,14,3,0,0,time.UTC),summary:cliScanSummary{
            Target:"http://127.0.0.1:8080/",Status:"completed",
            Findings:[]cliFinding{{Name:"Finding A"}},
            Stats:cliScanStats{Executed:8,Skipped:2},
        }},
        {path:"scan-2/scan.json",modified:time.Date(2026,12,3,14,2,0,0,time.UTC),summary:cliScanSummary{
            Target:"http://192.168.28.130/mutillidae/",Status:"completed",
            DiscoveryOnly:true,
            Endpoints:[]cliEndpoint{{URL:"http://192.168.28.130/mutillidae/index.php"}},
        }},
    }
    var out bytes.Buffer
    cliPrintReportTable(&out,reports,0,0,"",false)
    for _,want:=range []string{"TARGET","DATE / TIME","STATUS","MODE","FIND",
        "127.0.0.1:8080/","192.168.28.130/mutilli","SELECTED","8 executed / 2 skipped",
        "Active","Number shortcut"} {
        if !strings.Contains(out.String(),want) {t.Fatalf("missing %q in table: %s",want,out.String())}
    }
    // The passive report must be tagged Passive so its 0 findings is not read as empty.
    var passiveOut bytes.Buffer
    cliPrintReportTable(&passiveOut,reports,0,1,"",false)
    if !strings.Contains(passiveOut.String(),"Passive"){t.Fatalf("passive report not tagged Passive: %s",passiveOut.String())}
    if !strings.Contains(passiveOut.String(),"reconnaissance"){t.Fatalf("passive selected panel missing recon description: %s",passiveOut.String())}
    if strings.Contains(out.String(),"\x1b[2J") {t.Fatal("ANSI clear emitted into a non-TTY table")}
}
func TestCLIReportBrowserFilteringAndClipping(t *testing.T) {
    reports:=[]cliSavedReport{
        {name:"scan-first",summary:cliScanSummary{Target:"http://127.0.0.1:8080/",Status:"completed"}},
        {name:"scan-second",summary:cliScanSummary{Target:"http://192.168.28.130/mutillidae/",Status:"completed"}},
    }
    found:=cliFilterReports(reports,"mutillidae")
    if len(found)!=1||found[0].name!="scan-second"{t.Fatalf("bad filtering: %+v",found)}
    if len(cliFilterReports(reports,"no-match"))!=0{t.Fatal("filter should show no matches")}
    if got:=cliBrowserClip("123456789",6);got!="123..." {t.Fatalf("bad clipped label: %q",got)}
}
