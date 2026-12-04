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
