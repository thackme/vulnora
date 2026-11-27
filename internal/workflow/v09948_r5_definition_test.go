package workflow

import "testing"

func TestV09948R5BoundedDefinitionRejectsModifiedCommandsOrScope(t *testing.T) {
	baseline := Definition{
		ID: "r5-dvwa-command-bounded", VulnerabilityID: "php.command_injection", Kind: "vulnerability",
		Name: "bounded command proof", Severity: "medium", Description: "lab only", Remediation: "avoid shells",
		Steps:  []Step{{Use: "verify.dvwa_command_bounded", Value: "low", SaveAs: "verified"}},
		Result: Result{ConfirmedWhen: "verified", Status: "confirmed"},
	}
	reg := DefaultRegistry()
	if err := baseline.Validate(reg); err != nil {
		t.Fatal(err)
	}
	unsafe := baseline
	unsafe.Steps = append([]Step(nil), baseline.Steps...)
	unsafe.Steps[0].Value = "127.0.0.1 && whoami"
	if err := unsafe.Validate(reg); err == nil {
		t.Fatal("arbitrary command accepted")
	}
	unsafe = baseline
	unsafe.Steps = append([]Step(nil), baseline.Steps...)
	unsafe.Steps[0].Path = "http://example.com/"
	if err := unsafe.Validate(reg); err == nil {
		t.Fatal("custom destination accepted")
	}
	unsafe = baseline
	unsafe.Steps = append([]Step(nil), baseline.Steps...)
	unsafe.Steps[0].Value = "high"
	if err := unsafe.Validate(reg); err == nil {
		t.Fatal("unreviewed alternate security mode accepted")
	}
}
