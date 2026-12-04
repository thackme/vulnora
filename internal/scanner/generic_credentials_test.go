package scanner

import (
 "context"
 "fmt"
 "net/http"
 "net/http/httptest"
 "net/url"
 "strings"
 "testing"
 "time"
)

func genericAuthFixture(t *testing.T, tls bool) *httptest.Server {
 t.Helper()
 handler:=http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  switch {
  case r.URL.Path=="/app/" && r.Method=="GET":
   if cookie,e:=r.Cookie("sid");e==nil&&cookie.Value=="verified" {
    fmt.Fprint(w,"<html><h1>Welcome authenticated user</h1></html>")
   }else {fmt.Fprint(w,"<html><a href='login'>Sign in</a></html>")}
  case r.URL.Path=="/app/login"&&r.Method=="GET":
   http.SetCookie(w,&http.Cookie{Name:"csrf",Value:"safe",Path:"/app/",HttpOnly:true})
   fmt.Fprint(w,`<form method="POST" action="/app/login"><input type="hidden" name="csrf" value="safe"><input type="email" name="user"><input type="password" name="password"><input type="submit" value="Sign In"></form>`)
  case r.URL.Path=="/app/login"&&r.Method=="POST":
   _=r.ParseForm()
   csrf,e:=r.Cookie("csrf")
   if e!=nil||csrf.Value!="safe"||r.Form.Get("csrf")!="safe"||r.Form.Get("user")!="alice"||r.Form.Get("password")!="correct" {
    http.Error(w,"unauthorized",http.StatusUnauthorized);return
   }
   http.SetCookie(w,&http.Cookie{Name:"sid",Value:"verified",Path:"/app/",HttpOnly:true,Secure:tls})
   w.Header().Set("Location","/app/")
   w.WriteHeader(http.StatusFound)
  default:
   http.NotFound(w,r)
  }
 })
 if tls{return httptest.NewTLSServer(handler)}
 return httptest.NewServer(handler)
}

func TestGenericCredentialLoginSameOriginSession(t *testing.T) {
 for _,tls:=range []bool{false,true}{
  t.Run(fmt.Sprint("tls=",tls),func(t *testing.T){
   srv:=genericAuthFixture(t,tls);defer srv.Close()
   target,e:=url.Parse(srv.URL+"/app/");if e!=nil{t.Fatal(e)}
   client:=srv.Client();client.Timeout=2*time.Second
   cookie,e:=genericCredentialLogin(context.Background(),target,client,"alice","correct")
   if e!=nil {t.Fatal(e)}
   if !strings.Contains(cookie,"sid=verified")||strings.Contains(cookie,"correct"){t.Fatalf("invalid session")}
  })
 }
}

func TestGenericCredentialLoginFailsClosed(t *testing.T) {
 srv:=genericAuthFixture(t,false);defer srv.Close()
 target,_:=url.Parse(srv.URL+"/app/")
 cookie,e:=genericCredentialLogin(context.Background(),target,srv.Client(),"alice","wrong")
 if e==nil||cookie!="" {t.Fatalf("expected unverified login refusal; cookie=%q error=%v",cookie,e)}
 for _,raw:=range []string{"http://example.com/app/","http://user@example.com/app/","https://example.com/app/?credential=foo"} {
  parsed,_:=url.Parse(raw)
  if genericCredentialOrigin(parsed) {t.Errorf("unsafe credential origin accepted: %s",raw)}
 }
}
