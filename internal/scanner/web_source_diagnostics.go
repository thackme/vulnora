package scanner

// Read-only diagnostics for ordinary web applications. These checks operate
// solely on responses already retrieved within the authorized crawl scope.
import (
 "net/url"
 "path"
 "regexp"
 "strings"
)

type webSourceDiagnostics struct{}
func (webSourceDiagnostics) ID() string {return "generic-source-disclosure"}

var sqlErrorSignature=regexp.MustCompile(`(?i)(?:SQLSTATE\[[0-9A-Z]{5}\]|you have an error in your SQL syntax|ORA-[0-9]{5}|unclosed quotation mark after the character string|Microsoft OLE DB Provider for SQL Server)`)

func (webSourceDiagnostics) Check(resp Response) []Finding {
 if resp.StatusCode<200||resp.StatusCode>=600{return nil}
 u,e:=url.Parse(resp.URL);if e!=nil||u==nil{return nil}
 // A PHP source file returned as literal source can disclose server-side
 // logic and secrets. Never include source text or matched content in report.
 body:=strings.TrimSpace(resp.Body)
 ct:=strings.ToLower(resp.Header.Get("Content-Type"))
 if resp.StatusCode==200 && strings.EqualFold(path.Ext(u.Path),".php") &&
  (strings.Contains(ct,"text/plain")||strings.Contains(ct,"application/octet-stream")||ct=="") &&
  (strings.HasPrefix(body,"<?php")||strings.HasPrefix(body,"<?=")) &&
  len(body)>20 && (strings.Contains(body,";")||strings.Contains(body,"function ")) {
  return []Finding{{
   VulnerabilityID:"php.source_code_disclosure",RuleID:"web-php-source-disclosure",
   Name:"PHP source code served as plaintext",Severity:"high",Status:"confirmed",URL:resp.URL,
   Evidence:"An in-scope .php response returned literal PHP source text rather than executed HTML; source content redacted.",
   Description:"Application source code may expose internal logic or configuration.",
   Remediation:"Configure the server to execute PHP, disable plaintext source delivery, and investigate exposed credentials.",
   VerifiedEffect:"Literal PHP source delivery observed; no secrets recorded and no execution attempted",
   ExploitabilityStatus:"bounded_effect_verified",
  }}
 }
 // A database error alone is not proof of SQL injection. Report only an
 // information-disclosure observation, not confirmed injection.
 if (resp.StatusCode>=400||strings.Contains(strings.ToLower(body),"uncaught")) && sqlErrorSignature.MatchString(body) {
  return []Finding{webObservation("web-sql-error-disclosure","Database diagnostic disclosed to client",
   "low","observed",resp,
   "An in-scope response contained a recognized database error signature; diagnostic details redacted.",
   "Return generic errors to clients and log database diagnostics privately.")}
 }
 return nil
}
