package main

import(
    "bytes"
    "strings"
    "testing"
)

func TestCLIWideResultColumnsAndNoTruncation(t *testing.T) {
    t.Setenv("NO_COLOR","")
    var out bytes.Buffer
    report:=cliScanSummary{
        Target:"http://127.0.0.1:8080/",Status:"failed",
        Stats:cliScanStats{Requests:4,Executed:7,Skipped:22},
    }
    choices:=[]string{
        "View structured findings (severity, status, CWE, OWASP, URL)",
        "View observations","View attack surface (endpoints, forms, technologies)",
        "View assessment summary",
        "Open HTML evidence report","Show saved report paths","Return to main menu",
    }
    cliRenderResponsiveResults(&out,report,choices,0,116)
    got:=out.String()
    for _,want:=range []string{"ASSESSMENT SUMMARY","NEXT ACTION","ASSESSMENT INCOMPLETE",
        "No findings does not establish security.","Return to main menu","WORKFLOWS  7 executed / 22 skipped"}{
        if !strings.Contains(got,want){t.Errorf("missing %q in wide layout:\n%s",want,got)}
    }
    for _,line:=range strings.Split(got,"\n") {
        if len([]rune(line))>116{t.Errorf("line over 116 characters: %q",line)}
    }
}
func TestCLIResponsiveResultsNarrowFallback(t *testing.T) {
    t.Setenv("NO_COLOR","")
    var out bytes.Buffer
    cliRenderResponsiveResults(&out,cliScanSummary{Target:"http://localhost/",Status:"failed"},
        []string{"Return to main menu"},0,72)
    if strings.Contains(out.String(),"ASSESSMENT SUMMARY"){t.Fatal("narrow fallback incorrectly used wide columns")}
    if !strings.Contains(out.String(),"ASSESSMENT INCOMPLETE"){t.Fatal("missing failed scan warning")}
}
