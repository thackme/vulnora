package main

import (
 "strings"
 "testing"
)

func TestInteractiveScanErrorIsSafeAndUseful(t *testing.T) {
 safe:="Error: -max-active-requests above 20 requires -active -authorize-lab -scope path and finite -max-requests\n"
 if got:=interactiveScanError(safe);!strings.Contains(got,"finite -max-requests") {t.Fatalf("missing actionable error: %q",got)}
 for _,raw:=range []string{
  "Error: request to http://example.com/?token=supersecret failed",
  "Error: cookie environment variable is missing",
  "Error: something@example.com",
  "unexpected error without prefix",
 } {
  if got:=interactiveScanError(raw);got!="" {t.Errorf("unsafe or unstructured error exposed: %q",got)}
 }
}

func TestInteractiveCredentialTargetDoesNotDependOnPublicVsPrivateIP(t *testing.T) {
 for _,target:=range []string{
  "https://example.org/mutillidae/",
  "https://192.168.28.130/mutillidae/",
  "http://192.168.28.130/mutillidae/",
  "http://127.0.0.1:8080/mutillidae/",
 } {
  if !interactiveCredentialTarget(target) {t.Errorf("rejected approved Mutillidae origin %q",target)}
 }
 for _,target:=range []string{
  "http://example.org/mutillidae/",
  "https://example.org/",
  "https://example.org/mutillidae/other",
  "https://someone@example.org/mutillidae/",
  "https://example.org/mutillidae/?username=visible",
 } {
  if interactiveCredentialTarget(target) {t.Errorf("accepted unsupported or insecure adapter target %q",target)}
 }
}

func TestInteractiveCookieHeaderSupportsGenericWebApplications(t *testing.T) {
 got,err:=interactiveCookieHeader("https://site.example/","sessionid=abc123; csrftoken=def")
 if err!=nil||got!="sessionid=abc123; csrftoken=def"{t.Fatalf("generic cookie rejected: %q, %v",got,err)}
 legacy,err:=interactiveCookieHeader("http://127.0.0.1:8080/dvwa/","abc123")
 if err!=nil||legacy!="PHPSESSID=abc123; security=low" {t.Fatalf("DVWA legacy cookie broken: %q, %v",legacy,err)}
 other,err:=interactiveCookieHeader("https://site.example/","abc123")
 if err!=nil||other!="PHPSESSID=abc123"{t.Fatalf("legacy identifier incorrectly forced DVWA cookie: %q, %v",other,err)}
 for _,bad:=range []string{"","session=abc\nInjected: yes","invalid_cookie","one=1; broken"} {
  if bad=="invalid_cookie" {continue} // bare opaque IDs remain supported for PHP sessions
  if _,err:=interactiveCookieHeader("https://site.example/",bad);err==nil {t.Fatalf("invalid session cookie accepted: %q",bad)}
 }
}
