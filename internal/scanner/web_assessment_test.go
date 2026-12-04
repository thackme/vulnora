package scanner

import (
 "context"
 "net/http"
 "net/http/httptest"
 "strings"
 "testing"
)

func TestGenericWebSecurityObservations(t *testing.T) {
 checker:=webSecurityObservations{}
 https:=Response{URL:"https://site.example/login",StatusCode:200,Header:http.Header{},Body:"<html>Welcome</html>"}
 https.Header.Add("Set-Cookie","PHPSESSID=never-print-this; Path=/")
 got:=checker.Check(https)
 if len(got)!=2 {t.Fatalf("expected missing session cookie flag observations, got %+v",got)}
 for _,item:=range got {
  if item.Kind!="observation"||item.Status!="observed"||strings.Contains(item.Evidence,"never-print-this") {t.Fatalf("unsafe or misclassified observation %+v",item)}
 }
 httpPage:=Response{URL:"http://site.example/login",StatusCode:200,Header:http.Header{"Content-Type":[]string{"text/html"}},Body:`<form method="post"><input type="password" name="password"></form>`}
 result:=checker.Check(httpPage)
 if len(result)!=1||result[0].RuleID!="web-password-form-http"{t.Fatalf("password form observation: %+v",result)}
 list:=Response{URL:"https://site.example/files/",StatusCode:200,Header:http.Header{"Content-Type":[]string{"text/html"}},Body:`<title>Index of /files/</title><a href="../">Parent Directory</a>`}
 result=checker.Check(list)
 if len(result)!=1||result[0].RuleID!="web-directory-listing" {t.Fatalf("directory listing: %+v",result)}
 for _,body:=range []string{"<html><title>Index of sites</title></html>","<html><h1>Directory Index</h1></html>"} {
  list.Body=body
  if len(checker.Check(list))!=0 {t.Fatalf("false directory listing for %q",body)}
 }
}

func TestGeneralWebsiteCrawlIncludesSafeGETFormsAndUnquotedLinks(t *testing.T) {
 srv:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request) {
  w.Header().Set("Content-Type","text/html; charset=utf-8")
  switch r.URL.Path {
  case "/app/":
   _,_=w.Write([]byte(`<html><a href=/app/news>News</a><form method="GET" action="/app/search"><input name="q"></form><form method="POST" action="/app/delete"><input name="id"></form></html>`))
  case "/app/search","/app/news":
   _,_=w.Write([]byte("<html>OK</html>"))
  default:
   http.NotFound(w,r)
  }
 }))
 defer srv.Close()
 report,err:=Run(context.Background(),Config{Target:srv.URL+"/app/",Scope:"path",RulesDir:t.TempDir(),WorkflowsDir:t.TempDir(),MaxPages:6,MaxRequests:24})
 if err!=nil {t.Fatal(err)}
 foundSearch,foundNews:=false,false
 for _,link:=range report.Checked {
  if strings.HasSuffix(link,"/app/search"){foundSearch=true}
  if strings.HasSuffix(link,"/app/news"){foundNews=true}
  if strings.Contains(link,"/app/delete"){t.Fatal("unsafe POST form action crawled")}
 }
 if !foundSearch||!foundNews{t.Fatalf("failed to crawl ordinary GET form and unquoted link: %+v",report.Checked)}
}

func TestGenericSourceDisclosureAndSQLDiagnostics(t *testing.T) {
 checker:=webSourceDiagnostics{}
 php:=Response{URL:"https://site.example/source.php",StatusCode:200,
  Header:http.Header{"Content-Type":[]string{"text/plain"}},
  Body:"<?php $db_password='PRIVATE_SECRET'; echo 'hello';"}
 found:=checker.Check(php)
 if len(found)!=1||found[0].Status!="confirmed"||found[0].RuleID!="web-php-source-disclosure" {
  t.Fatalf("PHP source detection: %+v",found)
 }
 if strings.Contains(found[0].Evidence,"PRIVATE_SECRET"){t.Fatal("source disclosure leaked secret")}
 sql:=Response{URL:"https://site.example/api",StatusCode:500,Body:"SQLSTATE[42000]: syntax error near my_sensitive_query"}
 found=checker.Check(sql)
 if len(found)!=1||found[0].Status!="observed"||found[0].Kind!="observation" {t.Fatalf("SQL disclosure: %+v",found)}
 if strings.Contains(found[0].Evidence,"my_sensitive_query"){t.Fatal("database diagnostic leaked")}
 sql.StatusCode=200
 if len(checker.Check(sql))!=0 {t.Fatal("HTTP 200 text must not confirm SQL injection")}
 php.Body="<html><pre>&lt;?php echo 'documentation';&lt;/pre></html>"
 if len(checker.Check(php))!=0 {t.Fatal("documentation code sample misidentified as PHP source")}
}

func TestHTTPSPasswordFormInsecureAction(t *testing.T) {
 r:=Response{URL:"https://site.example/login",StatusCode:200,
 Header:http.Header{"Content-Type":[]string{"text/html"}},
 Body:`<form action="http://site.example/session" method="POST"><input type="password" name="p"></form>`}
 got:=webSecurityObservations{}.Check(r)
 if len(got)!=1||got[0].RuleID!="web-password-post-http"||got[0].Kind!="observation" {
  t.Fatalf("missing unsafe password POST observation: %+v",got)
 }
}

func TestPasswordGETFormObservation(t *testing.T) {
 r:=Response{URL:"https://site.example/login",StatusCode:200,
 Header:http.Header{"Content-Type":[]string{"text/html"}},
 Body:`<form action="/login"><input name="user"><input type="password" name="p" value="PRIVATE"></form>`}
 got:=webSecurityObservations{}.Check(r)
 if len(got)!=1||got[0].RuleID!="web-password-get-form"||got[0].Status!="observed"||strings.Contains(got[0].Evidence,"PRIVATE") {
  t.Fatalf("incorrect GET credential observation: %+v",got)
 }
 for _,body:=range []string{
  `<form method="POST"><input type="password" name="p"></form>`,
  `<form method="GET"><input type="password" name="p" disabled></form>`,
  `<form method="GET"><input type="password"></form>`,
  `<form method="GET"><input type="search" name="q"></form>`,
 } {
  r.Body=body
  if found:=(webSecurityObservations{}).Check(r);len(found)!=0 {t.Fatalf("unexpected observation: %+v",found)}
 }
}
