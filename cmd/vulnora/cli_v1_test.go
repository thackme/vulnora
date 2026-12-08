package main

import (
 "bufio"
 "bytes"
 "errors"
 "strings"
 "testing"
)

// interactiveAuthorize must gate every active scan on explicit consent. A
// loopback lab accepts a yes/no; any other target requires a typed phrase so a
// remote host is never actively scanned by a single accidental keypress.
func TestInteractiveAuthorizeGatesActiveScans(t *testing.T) {
 cases:=[]struct{name,target,input string;ok bool}{
  {"loopback yes","http://127.0.0.1:8080/","yes\n",true},
  {"loopback no","http://127.0.0.1:8080/","no\n",false},
  {"loopback blank defaults no","http://127.0.0.1:8080/","\n",false},
  {"remote exact phrase","https://example.org/","AUTHORIZE\n",true},
  {"remote wrong phrase","https://example.org/","authorize\n",false},
  {"remote yes is not enough","https://example.org/","yes\n",false},
 }
 for _,tc:=range cases {
  t.Run(tc.name,func(t *testing.T){
   var out bytes.Buffer
   m:=cliMenu{reader:bufio.NewReader(strings.NewReader(tc.input)),out:&out}
   err:=m.interactiveAuthorize(tc.target)
   if tc.ok {
    if err!=nil {t.Fatalf("expected authorization, got %v",err)}
   } else {
    if !errors.Is(err,errCLIReturnMainMenu){t.Fatalf("expected cancellation, got %v",err)}
    if !strings.Contains(out.String(),"no requests sent"){t.Fatalf("cancel must state no requests sent: %s",out.String())}
   }
  })
 }
}

// The R1 paired-canary marker must be freshly generated per run, not a
// build-time constant, and must never reuse the old pinned value.
func TestInteractiveCanaryMarkerIsFreshAndUnique(t *testing.T) {
 a,err:=interactiveCanaryMarker();if err!=nil{t.Fatal(err)}
 b,err:=interactiveCanaryMarker();if err!=nil{t.Fatal(err)}
 if a==b {t.Fatal("canary marker is not unique per run")}
 for _,marker:=range []string{a,b} {
  if !strings.HasPrefix(marker,"VULNORA_R1_CANARY_"){t.Fatalf("unexpected marker shape %q",marker)}
  if len(marker)!=len("VULNORA_R1_CANARY_")+32 {t.Fatalf("marker not 16 random bytes of hex: %q",marker)}
  if strings.Contains(marker,"VULNORA_R1_PAIRED_CANARY_2026_65"){t.Fatal("reused the retired hardcoded marker")}
 }
}

func TestInteractiveDefaultProfiles(t *testing.T) {
 for _,tc:=range []struct{auth int;want interactiveLimits}{
  {1,interactiveLimits{60,240,90,10}},
  {2,interactiveLimits{60,240,80,15}},
  {3,interactiveLimits{100,240,80,45}},
 }{
  if got:=interactiveDefault(tc.auth);got!=tc.want {
   t.Errorf("auth %d: got %+v, want %+v",tc.auth,got,tc.want)
  }
 }
}
func TestInteractiveCategoryApprovalScope(t *testing.T) {
 selected:=[]string{"R3","R6"}
 if !interactiveSelected(1,nil,"R8"){t.Fatal("full scan must include R8")}
 if interactiveSelected(3,nil,"R3"){t.Fatal("passive scan must not include R3")}
 if !interactiveSelected(2,selected,"R3")||!interactiveSelected(2,selected,"R6"){t.Fatal("selected vulnerabilities missing")}
 if interactiveSelected(2,selected,"R8"){t.Fatal("unselected vulnerability was enabled")}
}
func TestInteractiveLoopback(t *testing.T) {
 if !interactiveLoopback("http://127.0.0.1:8080/"){t.Fatal("loopback not recognized")}
 if interactiveLoopback("http://192.168.28.130/mutillidae/"){t.Fatal("private network is not loopback")}
}
