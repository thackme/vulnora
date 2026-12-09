package main

import (
    "bufio"
    "bytes"
    "errors"
    "os"
    "path/filepath"
    "strings"
    "testing"
)

func TestScanResultsMainMenuNavigation(t *testing.T) {
    report:=cliScanSummary{Target:"http://127.0.0.1:8080/",Status:"completed"}
    for _,tt:=range []struct{input string;main bool}{
        {"7\n",true},
        {"0\n",false},
    } {
        var out bytes.Buffer
        m:=cliMenu{reader:bufio.NewReader(strings.NewReader(tt.input)),out:&out}
        err:=m.scanResultsMenu("scan.json",report)
        if got:=errors.Is(err,errCLIReturnMainMenu);got!=tt.main{
            t.Fatalf("input %q: main navigation=%v err=%v",tt.input,got,err)
        }
    }
}

func TestSavedReportReturnToMainPropagates(t *testing.T) {
    root:=t.TempDir()
    dir:=filepath.Join(root,"scan-20261203-140300")
    if err:=os.MkdirAll(dir,0700);err!=nil{t.Fatal(err)}
    if err:=os.WriteFile(filepath.Join(dir,"scan.json"),
        []byte(`{"target":"http://127.0.0.1:8080/","status":"completed"}`),0600);err!=nil{t.Fatal(err)}
    // Reports -> Browse -> Open first report -> Return to main.
    var out bytes.Buffer
    m:=cliMenu{
        reader:bufio.NewReader(strings.NewReader("1\n1\n7\n")),
        out:&out,
        cfg:cliSession{outputDir:root},
    }
    err:=m.reportBrowser()
    if !errors.Is(err,errCLIReturnMainMenu){
        t.Fatalf("return from nested report browser did not reach main: %v\n%s",err,out.String())
    }
}
