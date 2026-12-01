package main

import (
    "bytes"
    "os"
    "path/filepath"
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
    for i:=0;i<len(args)-1;i++{if args[i]==flag&&args[i+1]==value{return true}}
    return false
}

func TestGuidedGenericPassiveDoesNotRequestActive(t *testing.T){
    got,_:=runGuidedScript(t,"1\n3\n1\nhttps://example.org/\n1\n1\n\nyes\n0\n0\n",nil)
    if len(got)!=1{t.Fatalf("expected one scan: %v",got)}
    for _,f:=range []string{"-active","-authorize-lab","-auth-contexts","-session-cookie-env"}{
        if hasCLIFlag(got[0],f){t.Fatalf("passive anonymous scan has %s",f)}
    }
}

func TestGuidedGenericCrossLoginUsesNamedContexts(t *testing.T){
    dir:=t.TempDir()
    path:=filepath.Join(dir,"contexts.json")
    if err:=os.WriteFile(path,[]byte(`{"alice":{"type":"cookie","cookie_env":"ALICE_COOKIE"},"bob":{"type":"cookie","cookie_env":"BOB_COOKIE"}}`),0600);err!=nil{t.Fatal(err)}
    got,_:=runGuidedScript(t,"1\n3\n1\nhttps://example.org/\n2\nAUTHORIZE\n3\n"+path+"\n\nyes\n0\n0\n",nil)
    if len(got)!=1||!hasCLIValue(got[0],"-auth-contexts",path)||
        !hasCLIFlag(got[0],"-active")||!hasCLIFlag(got[0],"-authorize-lab"){
        t.Fatalf("context scan mismatch: %v",got)
    }
}

func TestGuidedLabApprovalsExistOnlyDuringDispatch(t *testing.T){
    t.Setenv("VULNORA_R8_AUTHZ_APPROVED","OLD")
    _=os.Unsetenv("VULNORA_R8_LIFECYCLE_APPROVED")
    inside:=false
    got,_:=runGuidedScript(t,"1\n3\n4\nhttp://127.0.0.1:8080/\n2\nAUTHORIZE\nR8 YES\nSESSION YES\nCANARY YES\n\nyes\n0\n0\n",func(args []string){
        inside=os.Getenv("VULNORA_R8_AUTHZ_APPROVED")=="YES"&&
            os.Getenv("VULNORA_R8_LIFECYCLE_APPROVED")=="YES"
    })
    if len(got)!=1||!inside||!hasCLIValue(got[0],"-max-requests","240")||
        !hasCLIValue(got[0],"-max-active-requests","90")||
        !hasCLIValue(got[0],"-fi-canary","r1-fi-canary.txt"){
        t.Fatalf("lab scan not configured: %v",got)
    }
    if os.Getenv("VULNORA_R8_AUTHZ_APPROVED")!="OLD"||
        os.Getenv("VULNORA_R8_LIFECYCLE_APPROVED")!=""{
        t.Fatal("lab approvals persisted after a scan")
    }
}

func TestGuidedMutillidaeUploadRequiresSeparateConsent(t *testing.T){
    t.Setenv("VULNORA_MUT_USER","tester")
    t.Setenv("VULNORA_MUT_PASSWORD","private-password")
    _=os.Unsetenv("VULNORA_R3_UPLOAD_APPROVED")
    approved:=false
    got,out:=runGuidedScript(t,"1\n3\n3\nhttp://192.168.28.130/mutillidae/\n2\nAUTHORIZE\n\n\n1\nUPLOAD YES\n\nyes\n0\n0\n",func([]string){
        approved=os.Getenv("VULNORA_R3_UPLOAD_APPROVED")=="YES"
    })
    if len(got)!=1||!approved||
        !hasCLIValue(got[0],"-mutillidae-user-env","VULNORA_MUT_USER")||
        !hasCLIValue(got[0],"-mutillidae-password-env","VULNORA_MUT_PASSWORD")||
        !hasCLIValue(got[0],"-mutillidae-security-level","0"){
        t.Fatalf("Mutillidae profile mismatch: %v",got)
    }
    if strings.Contains(out,"private-password")||strings.Contains(strings.Join(got[0]," "),"private-password"){
        t.Fatal("password leaked in CLI output/args")
    }
    if os.Getenv("VULNORA_R3_UPLOAD_APPROVED")!=""{t.Fatal("R3 approval persisted after scan")}
}

func TestGuidedDVWAUsesSessionEnvAndOptionalBrowser(t *testing.T){
    t.Setenv("VULNORA_SESSION_COOKIE","PHPSESSID=private; security=low")
    got,out:=runGuidedScript(t,"1\n3\n2\nhttp://192.168.28.130/dvwa/\n2\nAUTHORIZE\n\nBROWSER YES\n\nyes\n0\n0\n",nil)
    if len(got)!=1||!hasCLIValue(got[0],"-session-cookie-env","VULNORA_SESSION_COOKIE")||!hasCLIFlag(got[0],"-browser-xss"){
        t.Fatalf("DVWA scan mismatch: %v",got)
    }
    if strings.Contains(out,"PHPSESSID=private"){t.Fatal("cookie leaked")}
}

func TestGuidedMutillidaeMissingSecretFailsClosed(t *testing.T){
    t.Setenv("VULNORA_MUT_USER","tester")
    _=os.Unsetenv("VULNORA_MUT_PASSWORD")
    got,_:=runGuidedScript(t,"1\n3\n3\nhttp://192.168.28.130/mutillidae/\n2\nAUTHORIZE\n\n\n0\n0\n",nil)
    if len(got)!=0{t.Fatalf("dispatched missing password: %v",got)}
}

func TestGuidedLabInvalidRemoteTargetRejected(t *testing.T){
    got,_:=runGuidedScript(t,"1\n3\n4\nhttps://example.org/\n0\n0\n",nil)
    if len(got)!=0{t.Fatal("remote target accepted as pinned loopback fixture")}
}

func TestGuidedEnvironmentValidation(t *testing.T){
    for _,name:=range []string{"BAD-NAME","A;B","1BAD","lowercase"}{
        if err:=cliConfiguredEnv(name);err==nil{t.Fatalf("accepted invalid env name %q",name)}
    }
    t.Setenv("VALID_COOKIE_ENV","cookie=value")
    if err:=cliConfiguredEnv("VALID_COOKIE_ENV");err!=nil{t.Fatal(err)}
}
