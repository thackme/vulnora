package main

import (
    "bytes"
    "os"
    "strings"
    "testing"
)

func runGuidedScript(t *testing.T, script string, handler func([]string)) ([][]string,string) {
    t.Helper()
    var output bytes.Buffer
    var commands [][]string
    err:=cliHome(strings.NewReader(script),&output,true,func(args []string)error{
        commands=append(commands,append([]string{},args...))
        if handler!=nil{handler(args)}
        return nil
    })
    if err!=nil{t.Fatal(err)}
    return commands,output.String()
}

func hasCLIFlag(args []string, flag string) bool {
    for _,arg:=range args{if arg==flag{return true}}
    return false
}
func hasCLIValue(args []string, flag,value string) bool {
    for i:=0;i<len(args)-1;i++ {if args[i]==flag&&args[i+1]==value{return true}}
    return false
}

func TestInteractiveFullScanOneApprovalAndPinnedFixture(t *testing.T) {
    t.Setenv("VULNORA_R8_AUTHZ_APPROVED","ORIGINAL")
    _=os.Unsetenv("VULNORA_R8_LIFECYCLE_APPROVED")
    _=os.Unsetenv("VULNORA_R3_UPLOAD_APPROVED")
    approved:=false
    got,out:=runGuidedScript(t,"1\n1\nhttp://127.0.0.1:8080/\n1\n\nAUTHORIZE ALL\n0\n0\n",func([]string){
        approved=os.Getenv("VULNORA_R8_AUTHZ_APPROVED")=="YES" &&
            os.Getenv("VULNORA_R8_LIFECYCLE_APPROVED")=="YES" &&
            os.Getenv("VULNORA_R3_UPLOAD_APPROVED")=="YES"
    })
    if len(got)!=1 || !approved {t.Fatalf("full scan not approved: %v, %s",got,out)}
    args:=got[0]
    for k,v:=range map[string]string{
        "-u":"http://127.0.0.1:8080/","-scope":"path","-max-pages":"60",
        "-max-requests":"240","-max-active-requests":"90","-timeout":"10s",
        "-fi-canary":"r1-fi-canary.txt","-fi-marker":"VULNORA_R1_PAIRED_CANARY_2026_65",
    } {
        if !hasCLIValue(args,k,v){t.Errorf("missing %s %s: %v",k,v,args)}
    }
    if !hasCLIFlag(args,"-active")||!hasCLIFlag(args,"-authorize-lab"){t.Fatal("missing active authorization flags")}
    if os.Getenv("VULNORA_R8_AUTHZ_APPROVED")!="ORIGINAL" ||
        os.Getenv("VULNORA_R8_LIFECYCLE_APPROVED")!="" ||
        os.Getenv("VULNORA_R3_UPLOAD_APPROVED")!="" {
        t.Fatal("scan-scoped approval leaked into parent environment")
    }
}

func TestInteractiveFullScanCancelledWithoutApproval(t *testing.T){
    got,_:=runGuidedScript(t,"1\n1\nhttp://127.0.0.1:8080/\n1\n\nno\n0\n0\n",nil)
    if len(got)!=0{t.Fatalf("scan dispatched without approval: %v",got)}
}

func TestInteractivePassiveNeverGrantsActiveConsent(t *testing.T){
    got,_:=runGuidedScript(t,"1\n3\nhttps://example.org/\n1\n\nyes\n0\n0\n",nil)
    if len(got)!=1 {t.Fatalf("expected one passive scan: %v",got)}
    for _,f:=range []string{"-active","-authorize-lab","-fi-canary"} {
        if hasCLIFlag(got[0],f){t.Fatalf("passive scan received %s",f)}
    }
    if !hasCLIValue(got[0],"-max-pages","60") || !hasCLIValue(got[0],"-max-requests","240") {
        t.Fatal("passive scan did not inherit full discovery budgets")
    }
}

func TestInteractiveSelectedVulnerabilitiesCollectAllWorkflows(t *testing.T){
    got,out:=runGuidedScript(t,"1\n2\nhttp://127.0.0.1:8080/\n1,9\n1\n\nAUTHORIZE ALL\n0\n0\n",nil)
    if len(got)!=1 {t.Fatalf("expected scan: %v\n%s",got,out)}
    ids:=""
    for i:=0;i+1<len(got[0]);i++{if got[0][i]=="-workflow-ids"{ids=got[0][i+1]}}
    if !strings.Contains(ids,"fi-canary") || !strings.Contains(ids,"phpinfo-workflow") {
        t.Fatalf("missing selected category definitions: %q",ids)
    }
}

func TestInteractiveGenericPrivateLabCapsAt80(t *testing.T){
    got,_:=runGuidedScript(t,"1\n1\nhttp://192.168.28.130/dvwa/\n1\n\nAUTHORIZE ALL\n0\n0\n",nil)
    if len(got)!=1 || !hasCLIValue(got[0],"-max-active-requests","80"){
        t.Fatalf("private host budget unexpected: %v",got)
    }
    if hasCLIFlag(got[0],"-fi-canary"){t.Fatal("pinned lab canary sent to different host")}
}

func TestInteractiveRemotePublicCapsAt20(t *testing.T){
    got,_:=runGuidedScript(t,"1\n1\nhttps://example.org/\n1\n\nAUTHORIZE ALL\n0\n0\n",nil)
    if len(got)!=1 || !hasCLIValue(got[0],"-max-active-requests","20"){
        t.Fatalf("public host budget unexpected: %v",got)
    }
    if hasCLIFlag(got[0],"-fi-canary"){t.Fatal("pinned lab canary sent to public target")}
}

func TestInteractiveExistingCookieEnvironment(t *testing.T){
    t.Setenv("VULNORA_SESSION_COOKIE","PHPSESSID=private; security=low")
    got,out:=runGuidedScript(t,"1\n1\nhttp://192.168.28.130/dvwa/\n2\n\n\nAUTHORIZE ALL\n0\n0\n",nil)
    if len(got)!=1 || !hasCLIValue(got[0],"-session-cookie-env","VULNORA_SESSION_COOKIE"){
        t.Fatalf("cookie scan mismatch: %v\n%s",got,out)
    }
    if strings.Contains(out,"PHPSESSID=private"){t.Fatal("cookie leaked to terminal")}
}

func TestGuidedEnvironmentValidation(t *testing.T) {
    for _,name:=range []string{"BAD-NAME","A;B","1BAD","lowercase"}{
        if err:=cliConfiguredEnv(name);err==nil{t.Fatalf("accepted invalid env name %q",name)}
    }
    t.Setenv("VALID_COOKIE_ENV","cookie=value")
    if err:=cliConfiguredEnv("VALID_COOKIE_ENV");err!=nil{t.Fatal(err)}
}
