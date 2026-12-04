package scanner

// Site-agnostic, non-invasive web security observations. These checks use
// already-fetched pages only: they do not guess administrative URLs, submit
// forms, or change server state. Observations are not exploitability proofs.
import (
    "net/url"
    "regexp"
    "strings"
)

type webSecurityObservations struct{}
func (webSecurityObservations) ID() string { return "generic-web-security" }

var passwordInputTag = regexp.MustCompile(`(?is)<input\b[^>]*\btype\s*=\s*(?:"password"|'password'|password)(?:\s|/|>)`)
var directoryListingTitle = regexp.MustCompile(`(?is)<title>\s*Index of\s+/[^<]*</title>`)

func webObservation(rule, name, severity, status string, response Response, evidence, remediation string) Finding {
 return Finding{Kind:"observation", RuleID:rule,Name:name,Severity:severity,Status:status,URL:response.URL,
  Evidence:evidence,Description:"Passive observation from an existing in-scope HTTP response; no exploit was attempted.",
  Remediation:remediation}
}
func sessionCookieName(name string) bool {
 switch strings.ToLower(strings.TrimSpace(name)) {
 case "phpsessid","jsessionid","asp.net_sessionid","connect.sid","session","sessionid","sid","auth_session","session_id":
  return true
 }
 return false
}

func (webSecurityObservations) Check(resp Response) []Finding {
 if resp.StatusCode<200||resp.StatusCode>=400 {return nil}
 u,e:=url.Parse(resp.URL);if e!=nil||u==nil {return nil}
 results:=[]Finding{}
 htmlResponse:=isHTML(resp.Header.Get("Content-Type"),resp.Body)
 // A password form submitted over cleartext HTTP is an observable risk,
 // independently of the site's framework or deployment technology.
 if u.Scheme=="http" && htmlResponse && passwordInputTag.MatchString(resp.Body) {
  results=append(results,webObservation("web-password-form-http","Password input served over unencrypted HTTP",
   "medium","observed",resp,"A password input was present in an HTTP page; no credentials were submitted.",
   "Serve the login page and submission endpoint exclusively over HTTPS."))
 }
 // Password inputs in GET forms can expose credentials in URLs, browser
 // history and logs. Inspect markup only; never submit the form.
 if htmlResponse {
  for _,form:=range extractForms(resp.URL,resp.Body) {
   if !strings.EqualFold(form.Method,"GET") {continue}
   for _,control:=range form.Controls {
    if control.Type=="password" && !control.Disabled {
     results=append(results,webObservation("web-password-get-form","Password form uses GET submission",
      "medium","observed",resp,"An enabled named password input is present in a GET form; no submission was performed.",
      "Use HTTPS POST for credentials and avoid recording sensitive values in URLs or logs."))
     break
    }
   }
   if len(results)>0 && results[len(results)-1].RuleID=="web-password-get-form" {break}
  }
 }
 if u.Scheme=="https" && htmlResponse {
  for _,form:=range extractForms(resp.URL,resp.Body) {
   action,err:=url.Parse(form.Action)
   if err!=nil||action==nil||action.Scheme!="http"||!strings.EqualFold(form.Method,"POST") {continue}
   hasPassword:=false
   for _,control:=range form.Controls {
    if control.Type=="password" {hasPassword=true;break}
   }
   if hasPassword {
    results=append(results,webObservation("web-password-post-http","HTTPS password form submits over HTTP",
     "high","observed",resp,
     "A password form on an HTTPS page targets a cleartext HTTP action; action URL and values redacted.",
     "Require an HTTPS submission endpoint and prohibit credential-bearing HTTP redirects."))
    break
   }
  }
 }
 if u.Scheme=="https" {
  insecure,scriptReadable:=false,false
  for _,raw:=range resp.Header.Values("Set-Cookie") {
   pieces:=strings.Split(raw,";")
   first:=strings.SplitN(strings.TrimSpace(pieces[0]),"=",2)
   if len(first)!=2||!sessionCookieName(first[0]) {continue}
   secure,httpOnly:=false,false
   for _,piece:=range pieces[1:] {
    flag:=strings.ToLower(strings.TrimSpace(strings.SplitN(piece,"=",2)[0]))
    if flag=="secure" {secure=true}
    if flag=="httponly" {httpOnly=true}
   }
   if !secure {insecure=true}
   if !httpOnly {scriptReadable=true}
  }
  if insecure {results=append(results,webObservation("web-session-cookie-no-secure",
   "Session cookie is missing Secure attribute","low","observed",resp,
   "An HTTPS response set a recognized session cookie without the Secure flag; cookie value redacted.",
   "Set Secure on session cookies and use HTTPS throughout the session."))}
  if scriptReadable {results=append(results,webObservation("web-session-cookie-no-httponly",
   "Session cookie is missing HttpOnly attribute","low","observed",resp,
   "An HTTPS response set a recognized session cookie without HttpOnly; cookie value redacted.",
   "Set HttpOnly on session cookies unless script access is explicitly required."))}
 }
 if htmlResponse && directoryListingTitle.MatchString(resp.Body) &&
  (strings.Contains(strings.ToLower(resp.Body),"parent directory")||strings.Contains(resp.Body,`href="../"`)||strings.Contains(resp.Body,`href='../'`)) {
  results=append(results,webObservation("web-directory-listing","Directory index is publicly browsable",
   "low","observed",resp,"Directory listing structure was visible in an already-crawled HTML response; filenames redacted.",
   "Disable automatic directory indexes or enforce appropriate access restrictions."))
 }
 return results
}
