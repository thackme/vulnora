package scanner

// Generic credential login is an opt-in, bounded, same-origin HTML-form
// adapter. It never attempts password guessing or sends credentials to
// an unrelated endpoint, and does not claim a session without a control.
import (
 "bytes"
 "context"
 "errors"
 "html"
 "io"
 "net"
 "net/http"
 "net/http/cookiejar"
 "net/url"
 "strings"
)

type genericLoginForm struct {
 action *url.URL
 values url.Values
 userField string
 passField string
}

func genericCredentialOrigin(target *url.URL) bool {
 if target==nil||target.Host==""||target.User!=nil||target.RawQuery!=""||target.Fragment!="" {return false}
 if target.Scheme=="https" {return true}
 if target.Scheme!="http" {return false}
 ip:=net.ParseIP(target.Hostname())
 return ip!=nil&&ip.To4()!=nil&&(ip.IsPrivate()||ip.IsLoopback())
}

func genericHasPasswordForm(body []byte) bool {
 for _,match:=range mutLoginForm.FindAllStringSubmatch(string(body),-1) {
  for _,tag:=range mutLoginInput.FindAllStringSubmatch(match[2],-1) {
   if strings.EqualFold(mutLoginAttrs(tag[1])["type"],"password") {return true}
  }
 }
 return false
}

func genericLoginFormFromPage(page *url.URL, body []byte, scope *url.URL) (genericLoginForm,bool) {
 var found genericLoginForm
 count:=0
 for _,match:=range mutLoginForm.FindAllStringSubmatch(string(body),-1) {
  props:=mutLoginAttrs(match[1])
  if !strings.EqualFold(props["method"],"POST") {continue}
  action:=strings.TrimSpace(props["action"])
  parsed,e:=url.Parse(action);if e!=nil||parsed.User!=nil||parsed.Fragment!="" {continue}
  resolved:=page.ResolveReference(parsed)
  if resolved.Scheme!=scope.Scheme||resolved.Host!=scope.Host||!strings.HasPrefix(resolved.EscapedPath(),scope.EscapedPath()) {continue}
  if resolved.RawQuery!="" && len(resolved.RawQuery)>512 {continue}
  values:=url.Values{}
  userField,passField:="",""
  valid:=true
  for _,tag:=range mutLoginInput.FindAllStringSubmatch(match[2],-1) {
   attrs:=mutLoginAttrs(tag[1])
   name:=attrs["name"]
   if name=="" {continue}
   if len(name)>80||strings.ContainsAny(name,"\r\n") {valid=false;break}
   switch strings.ToLower(attrs["type"]) {
   case "password":
    if passField!="" {valid=false;break}
    passField=name
   case "text","email":
    if userField=="" {userField=name}
   case "hidden":
    if len(attrs["value"])>4096 {valid=false;break}
    values.Set(name,attrs["value"])
   case "submit":
    if len(attrs["value"])<256 {values.Set(name,attrs["value"])}
   case "button","checkbox","radio","file","reset","image":
    // Never submit an unrelated control.
   case "":
    if userField=="" {userField=name}
   }
  }
  if !valid||userField==""||passField=="" {continue}
  count++;found=genericLoginForm{resolved,values,userField,passField}
 }
 return found,count==1
}

// genericCredentialLogin performs bounded discovery, one POST, and a
// before/after authenticated-control GET. The returned cookie is ephemeral.
func genericCredentialLogin(ctx context.Context, target *url.URL, shared *http.Client, username,password string) (string,error) {
 if !genericCredentialOrigin(target)||username==""||password=="" {return "",errors.New("generic login requires authorized HTTPS target or private HTTP lab and credentials")}
 jar,_:=cookiejar.New(nil)
 client:=*shared
 client.Jar=jar
 client.CheckRedirect=func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}
 base:=*target
 base.RawQuery="";base.Fragment=""
 // A bounded set of common login routes, never a credential spray.
 paths:=[]string{base.EscapedPath()}
 for _,name:=range []string{"login","login.php","signin","sign-in"} {
  paths=append(paths,strings.TrimSuffix(base.EscapedPath(),"/")+"/"+name)
 }
 get:=func(location *url.URL,authed bool)(int,[]byte,string,error){
  if location.Scheme!=base.Scheme||location.Host!=base.Host||!strings.HasPrefix(location.EscapedPath(),base.EscapedPath()) {return 0,nil,"",errors.New("login URL outside target scope")}
  request,e:=http.NewRequestWithContext(ctx,"GET",location.String(),nil);if e!=nil{return 0,nil,"",e}
  if !authed { request.Header.Set("Cookie","") }
  res,e:=client.Do(request);if e!=nil{return 0,nil,"",errors.New("login page unavailable")}
  defer res.Body.Close()
  body,e:=io.ReadAll(io.LimitReader(res.Body,256*1024+1))
  if e!=nil||len(body)>256*1024{return 0,nil,"",errors.New("login response too large or unavailable")}
  return res.StatusCode,body,res.Header.Get("Location"),nil
 }
 var form genericLoginForm
 found:=false
 for _,path:=range paths {
  page:=base
  page.Path=path
  status,body,_,e:=get(&page,false)
  if e!=nil {continue}
  if status!=200 {continue}
  f,ok:=genericLoginFormFromPage(&page,body,&base)
  if ok {form=f;found=true;break}
 }
 if !found {return "",errors.New("no unique supported same-origin POST username/password form found; configure application-specific authentication")}
 // Baseline protected page, before creating any authenticated cookie.
 _,before,_,e:=get(&base,false);if e!=nil {return "",errors.New("cannot establish anonymous login control")}
 form.values.Set(form.userField,username)
 form.values.Set(form.passField,password)
 encoded:=form.values.Encode()
 req,e:=http.NewRequestWithContext(ctx,"POST",form.action.String(),strings.NewReader(encoded))
 if e!=nil {return "",errors.New("cannot prepare login form")}
 req.Header.Set("Content-Type","application/x-www-form-urlencoded")
 res,e:=client.Do(req);if e!=nil {return "",errors.New("login submission failed")}
 redirect:=res.Header.Get("Location")
 postStatus:=res.StatusCode
 _,_ = io.Copy(io.Discard,io.LimitReader(res.Body,8192));res.Body.Close()
 if postStatus!=200&&postStatus!=302&&postStatus!=303 {return "",errors.New("login rejected")}
 // Validate all cookie domains and the scope of the authenticated session.
 cookies:=jar.Cookies(&base)
 if len(cookies)==0 {return "",errors.New("login did not create a session cookie")}
 _,after,_,e:=get(&base,true)
 if e!=nil{return "",errors.New("authenticated session check failed")}
 verified:=!bytes.Equal(before,after)&&!genericHasPasswordForm(after)
 if !verified&&redirect!="" {
  ref,err:=url.Parse(redirect)
  if err==nil&&ref.User==nil {
   dest:=form.action.ResolveReference(ref)
   if dest.Scheme==base.Scheme&&dest.Host==base.Host&&strings.HasPrefix(dest.EscapedPath(),base.EscapedPath())&&dest.RawQuery=="" {
    // Anonymous comparison with an isolated, cookie-free client.
    anon:=client
    anon.Jar=nil
    rq,_:=http.NewRequestWithContext(ctx,"GET",dest.String(),nil)
    br,er:=anon.Do(rq)
    if er==nil {
     beforeStatus:=br.StatusCode
     baseline,_:=io.ReadAll(io.LimitReader(br.Body,256*1024+1));br.Body.Close()
     afterStatus,authenticated,_,er2:=get(dest,true)
     verified=er2==nil&&(beforeStatus!=afterStatus||!bytes.Equal(baseline,authenticated))&&!genericHasPasswordForm(authenticated)
    }
   }
  }
 }
 if !verified{return "",errors.New("login session could not be verified against anonymous access")}
 header:=make([]string,0,len(cookies))
 for _,cookie:=range cookies {
  if cookie.Name==""||strings.ContainsAny(cookie.Name+cookie.Value,";\r\n") {return "",errors.New("invalid session cookie")}
  header=append(header,cookie.Name+"="+cookie.Value)
 }
 _=html.EscapeString // keep standard HTML handling explicit in shared parser
 return strings.Join(header,"; "),nil
}
