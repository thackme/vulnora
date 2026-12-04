package main

import (
 "strings"
 "testing"
)

func TestInteractiveActiveLimitMatchesScannerPolicy(t *testing.T) {
 cases:=[]struct{target string;want int}{
  {"http://base.easari.com/",20},
  {"https://base.easari.com/",20},
  {"https://192.168.28.130/",20},
  {"http://192.168.28.130/dvwa/",80},
  {"http://127.0.0.1:8080/",90},
  {"http://[::1]:8080/",20},
  {"http://8.8.8.8/",20},
 }
 for _,tc:=range cases {
  if got:=interactiveActiveLimit(tc.target);got!=tc.want {
   t.Errorf("%s: limit=%d, want %d",tc.target,got,tc.want)
  }
  bounded,changed:=interactiveBoundedLimits(tc.target,interactiveLimits{Pages:60,Requests:240,Active:90,Timeout:10})
  if bounded.Active!=tc.want || changed!=(tc.want!=90) {t.Errorf("%s: bounded=%+v changed=%t",tc.target,bounded,changed)}
 }
}

func TestInteractiveScanErrorIsSafeAndUseful(t *testing.T) {
 safe:="Error: -max-active-requests above 20 requires -active -authorize-lab -scope path, finite -max-requests and private IPv4 HTTP lab\n"
 if got:=interactiveScanError(safe);!strings.Contains(got,"private IPv4") {t.Fatalf("missing actionable error: %q",got)}
 for _,raw:=range []string{
  "Error: request to http://example.com/?token=supersecret failed",
  "Error: cookie environment variable is missing",
  "Error: something@example.com",
  "unexpected error without prefix",
 } {
  if got:=interactiveScanError(raw);got!="" {t.Errorf("unsafe or unstructured error exposed: %q",got)}
 }
}
