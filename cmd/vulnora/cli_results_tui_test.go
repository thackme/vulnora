package main

import (
    "bytes"
    "strings"
    "testing"
)

func TestCLIResultsWorkspaceFailedScanIsNotClean(t *testing.T) {
    t.Setenv("NO_COLOR","")
    r:=cliScanSummary{Target:"http://127.0.0.1:8080/",Status:"failed",
        Stats:cliScanStats{Requests:4,Executed:7,Skipped:22}}
    var out bytes.Buffer
    cliRenderResultWorkspace(&out,r,[]string{"View findings","Return to main menu"},0)
    result:=out.String()
    for _,required:=range []string{"STATUS     FAILED","ASSESSMENT INCOMPLETE",
        "No findings does not establish that the target is secure.",
        "REQUESTS   4","Return to main menu"} {
        if !strings.Contains(result,required){t.Fatalf("missing %q:\n%s",required,result)}
    }
    if strings.Contains(result,"No findings recorded by this completed assessment.") {
        t.Fatal("failed scan must not appear as successful zero-findings scan")
    }
}
func TestCLIResultsWorkspaceCompletedAndSafeWidth(t *testing.T) {
    t.Setenv("NO_COLOR","")
    r:=cliScanSummary{Target:"http://user:secret@example.local/test?token=abc",
        Status:"completed",Findings:[]cliFinding{{Name:"PHP configuration exposure",Severity:"medium"}}}
    var out bytes.Buffer
    cliRenderResultWorkspace(&out,r,[]string{"View findings"},0)
    result:=out.String()
    for _,required:=range []string{"STATUS     COMPLETED","FINDING PREVIEW","PHP configuration exposure"} {
        if !strings.Contains(result,required){t.Fatalf("missing %q:\n%s",required,result)}
    }
    if strings.Contains(result,"secret")||strings.Contains(result,"token=abc"){t.Fatal("report target leaked sensitive URL components")}
    for _,line:=range strings.Split(result,"\n"){
        if len([]rune(line))>62{t.Fatalf("line exceeds 62 columns: %q",line)}
    }
}
