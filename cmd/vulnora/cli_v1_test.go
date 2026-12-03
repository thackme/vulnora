package main

import "testing"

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
