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
