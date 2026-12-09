package verification

import (
	"context"
	"github.com/thackme/vulnora/internal/operations/contract"
	"net/url"
	"strings"
	"testing"
)

func TestCommandInjectionLab(t *testing.T) {
	base := "http://127.0.0.1:8080/command-vulnerable.php?input="
	mk := func(input, body string) contract.Response {
		return contract.Response{Method: "GET", URL: base + url.QueryEscape(input), Status: 200, Body: body}
	}
	values := map[string]any{"probe": mk("VULNORA_CMD_BASE && echo VULNORA_CMD_EXEC_2026", "VULNORA_CMD_BASE\nVULNORA_CMD_EXEC_2026"), "base": mk("VULNORA_CMD_BASE", "VULNORA_CMD_BASE"), "control": mk("VULNORA_CMD_UNRELATED", "VULNORA_CMD_UNRELATED")}
	step := contract.Step{Input: "probe", Baseline: "base", ReferenceProof: "control", Parameter: "input", Value: "VULNORA_CMD_EXEC_2026", DenyMarker: "VULNORA_CMD_BASE"}
	got, err := CommandInjectionLab(step, values, nil, context.Background())
	if err != nil || got != true {
		t.Fatalf("wanted verified got %v err %v", got, err)
	}
	var confirmed contract.ValidationDiagnostic
	confirmCtx := contract.WithValidationSink(context.Background(), func(d contract.ValidationDiagnostic) { confirmed = d })
	if _, err := CommandInjectionLab(step, values, nil, confirmCtx); err != nil {
		t.Fatalf("confirm run: %v", err)
	}
	if confirmed.Outcome != "confirmed" ||
		!strings.Contains(confirmed.Reason, "VULNORA_CMD_BASE") ||
		!strings.Contains(confirmed.Reason, "VULNORA_CMD_EXEC_2026") {
		t.Fatalf("confirmed diagnostic must record captured command output: %+v", confirmed)
	}
	probe := values["probe"].(contract.Response)
	probe.Body = "VULNORA_CMD_BASE"
	values["probe"] = probe
	got, err = CommandInjectionLab(step, values, nil, context.Background())
	if err != nil || got != false {
		t.Fatalf("wanted negative got %v err %v", got, err)
	}
	var diagnostic contract.ValidationDiagnostic
	ctx := contract.WithValidationSink(context.Background(), func(d contract.ValidationDiagnostic) { diagnostic = d })
	_, err = CommandInjectionLab(step, values, nil, ctx)
	if err != nil || diagnostic.Outcome != "not_observed" {
		t.Fatalf("expected explicit negative: %+v, %v", diagnostic, err)
	}
	control := values["control"].(contract.Response)
	control.Status = 500
	values["control"] = control
	_, err = CommandInjectionLab(step, values, nil, ctx)
	if err != nil || diagnostic.Outcome != "inconclusive" {
		t.Fatalf("expected inconclusive: %+v, %v", diagnostic, err)
	}
	control.Status = 200
	values["control"] = control
	probe.Body = "VULNORA_CMD_BASE\nVULNORA_CMD_EXEC_2026"
	probe.URL = strings.Replace(probe.URL, "127.0.0.1", "example.com", 1)
	values["probe"] = probe
	if _, err = CommandInjectionLab(step, values, nil, context.Background()); err == nil {
		t.Fatal("must reject non-loopback")
	}
}

func TestCommandInjectionLabWindowsWhitespaceAndReflection(t *testing.T) {
	mk := func(endpoint, input, body string) contract.Response {
		return contract.Response{Method: "GET", URL: "http://127.0.0.1:8080/" + endpoint + "?input=" + url.QueryEscape(input), Status: 200, Body: body}
	}
	step := contract.Step{Input: "probe", Baseline: "base", ReferenceProof: "control", Parameter: "input", Value: "VULNORA_CMD_EXEC_2026", DenyMarker: "VULNORA_CMD_BASE"}
	for _, tc := range []struct {
		name, endpoint, body string
		want                 bool
	}{
		{"windows cmd output", "command-vulnerable.php", "VULNORA_CMD_BASE \r\nVULNORA_CMD_EXEC_2026\r\n", true},
		{"unix output", "command-vulnerable.php", "VULNORA_CMD_BASE\nVULNORA_CMD_EXEC_2026\n", true},
		{"reflected input", "command-secure.php", "VULNORA_CMD_BASE && echo VULNORA_CMD_EXEC_2026", false},
		{"extra line", "command-vulnerable.php", "VULNORA_CMD_BASE\nVULNORA_CMD_EXEC_2026\nextra", false},
		{"marker only", "command-vulnerable.php", "VULNORA_CMD_EXEC_2026", false},
		{"reordered lines", "command-vulnerable.php", "VULNORA_CMD_EXEC_2026\nVULNORA_CMD_BASE", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			values := map[string]any{
				"probe":   mk(tc.endpoint, "VULNORA_CMD_BASE && echo VULNORA_CMD_EXEC_2026", tc.body),
				"base":    mk(tc.endpoint, "VULNORA_CMD_BASE", "VULNORA_CMD_BASE\r\n"),
				"control": mk(tc.endpoint, "VULNORA_CMD_UNRELATED", "VULNORA_CMD_UNRELATED\r\n"),
			}
			got, err := CommandInjectionLab(step, values, nil, context.Background())
			if err != nil || got != tc.want {
				t.Fatalf("got=%v err=%v want=%v", got, err, tc.want)
			}
		})
	}
}
