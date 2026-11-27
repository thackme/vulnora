package scanner

import (
 "context"
 "net/http"
 "net/http/httptest"
 "reflect"
 "sort"
 "testing"
)

func TestP391RelativeWorkflowDirectoryEquivalence(t *testing.T) {
 srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
  w.Header().Set("X-Powered-By", "PHP/8.2.12")
  switch r.URL.Path {
  case "/dvwa": http.Redirect(w,r,"/dvwa/",http.StatusFound)
  case "/dvwa/": http.Redirect(w,r,"/dvwa/login.php",http.StatusFound)
  case "/dvwa/login.php": _,_ = w.Write([]byte("<html><form action='/dvwa/login.php'><input type='password' name='password'></form></html>"))
  case "/dvwa/phpinfo.php": _,_ = w.Write([]byte("PHP Version 8.2.12"))
  default: t.Errorf("workflow escaped directory scope: %s",r.URL.Path); http.NotFound(w,r)
  }
 }))
 defer srv.Close()
 wd:=t.TempDir()
 rules:=t.TempDir()
 writeFixture(t,wd,"header.yaml","id: php-header-workflow\nname: PHP header\nsteps:\n  - use: http.get\n    path: ./\n    save_as: response\n  - use: response.header_contains\n    input: response\n    header: X-Powered-By\n    value: PHP\n    save_as: matched\nresult:\n  confirmed_when: matched\n  status: potential\n")
 writeFixture(t,wd,"info.json",`{"id":"phpinfo-workflow","name":"PHP info","steps":[{"use":"http.get","path":"./phpinfo.php","save_as":"r"},{"use":"response.body_contains","input":"r","value":"PHP Version","save_as":"m"}],"result":{"confirmed_when":"m","status":"potential"}}`)
 type result struct { executed int; skipped int; findings []string }
 run:=func(suffix string) result {
  t.Helper()
  rep,err:=Run(context.Background(),Config{Target:srv.URL+suffix,RulesDir:rules,WorkflowsDir:wd,Scope:"path",MaxPages:5})
  if err!=nil {t.Fatal(err)}
  if rep.Status!="completed" {t.Fatalf("%s: scan=%s, errors=%v",suffix,rep.Status,rep.Errors)}
  var f []string
  for _,item:=range rep.Findings { f=append(f,item.RuleID) }
  sort.Strings(f)
  return result{rep.Stats.WorkflowsExecuted,rep.Stats.WorkflowsSkipped,f}
 }
 a:=run("/dvwa")
 b:=run("/dvwa/")
 if !reflect.DeepEqual(a,b) {t.Fatalf("workflow parity mismatch /dvwa=%+v /dvwa/=%+v",a,b)}
 if a.executed!=2 || a.skipped!=0 || len(a.findings)!=2 {t.Fatalf("relative workflows did not execute as expected: %+v",a)}
}
