package main

import (
 "strings"
 "testing"
)

func TestNativeUpdaterNotAccidentallyEnabledForSourceInstall(t *testing.T) {
 // Source checkout must not allow -yes (or --yes) to trigger any native installer.
 err := managementCommand("update", []string{"--yes"})
 if err == nil || !strings.Contains(err.Error(), "-yes is only supported") {
  t.Fatalf("source update --yes should be rejected before side effects, got: %v", err)
 }
}

func TestUpdaterRejectsUnexpectedCLIArguments(t *testing.T) {
 if err:=managementCommand("update",[]string{"--yes","other.msi"});err==nil {
  t.Fatal("update accepted a user-supplied arbitrary installer file")
 }
 if err:=managementCommand("check-update",[]string{"--yes"});err==nil {
  t.Fatal("check-update accepted an update-only flag")
 }
 if err:=managementCommand("doctor",[]string{"--yes"});err==nil {
  t.Fatal("doctor accepted update-only flag")
 }
}
