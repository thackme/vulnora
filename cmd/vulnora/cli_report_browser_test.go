package main

import (
    "os"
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
