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
