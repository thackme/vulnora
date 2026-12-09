package main

import (
	"bufio"
	"bytes"
	"flag"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestCLIPolishHelper re-runs main() in a child process so exit codes and
// stderr can be checked. It does nothing in a normal test run.
func TestCLIPolishHelper(t *testing.T) {
	if os.Getenv("VULNORA_CLI_HELPER") != "1" {
		return
	}
	args := strings.Split(os.Getenv("VULNORA_CLI_ARGS"), " ")
	os.Args = append([]string{"vulnora"}, args...)
	main()
	os.Exit(0)
}

func runCLI(t *testing.T, args string) (string, int) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestCLIPolishHelper$")
	cmd.Env = append(os.Environ(), "VULNORA_CLI_HELPER=1", "VULNORA_CLI_ARGS="+args)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return out.String(), code
}

func TestScanWithoutTargetSaysUIsMissing(t *testing.T) {
	out, code := runCLI(t, "scan")
	if code != 2 || !strings.Contains(out, "scan requires -u URL") {
		t.Fatalf("exit=%d output=%q", code, out)
	}
	if strings.Contains(out, "dvwa-command-post") {
		t.Fatalf("missing -u should not dump the whole command reference: %q", out)
	}
}

func TestScanRejectsNegativePages(t *testing.T) {
	out, code := runCLI(t, "scan -u http://127.0.0.1:1/ -max-pages -1")
	if code == 0 || !strings.Contains(out, "-max-pages cannot be negative") {
		t.Fatalf("exit=%d output=%q", code, out)
	}
}

func TestAdvisoryCheckRequiresVersion(t *testing.T) {
	out, code := runCLI(t, "advisory-check")
	if code != 2 || !strings.Contains(out, "requires -php-version") {
		t.Fatalf("exit=%d output=%q", code, out)
	}
	if strings.Contains(out, "version=unknown") {
		t.Fatalf("should not print per-CVE unknown results without a version: %q", out)
	}
}

func TestOperatorsUsageListsClasses(t *testing.T) {
	fs := flag.NewFlagSet("operators", flag.ContinueOnError)
	fs.Bool("json", false, "print JSON")
	fs.String("class", "", "only this safety class")
	var b bytes.Buffer
	fs.SetOutput(&b)
	writeOperatorsUsage(&b, fs)
	for _, c := range []string{"passive", "build", "request", "active"} {
		if !strings.Contains(b.String(), "\n  "+c+" ") {
			t.Errorf("operators usage does not describe class %q:\n%s", c, b.String())
		}
	}
}

func TestInteractiveLimitsUnlimitedAndCap(t *testing.T) {
	ok := []interactiveLimits{{0, 0, 20, 10}, {0, 0, 90, 10}, {0, 240, 90, 10}, {60, 240, 90, 10}}
	for _, l := range ok {
		if err := validateInteractiveLimits(l); err != nil {
			t.Errorf("%+v should be valid: %v", l, err)
		}
	}
	bad := []interactiveLimits{{-1, 0, 20, 10}, {10, -1, 20, 10}, {10, 50, 60, 10}, {10, 240, 91, 10}, {10, 240, 0, 10}, {10, 240, 20, 0}}
	for _, l := range bad {
		if err := validateInteractiveLimits(l); err == nil {
			t.Errorf("%+v should be rejected", l)
		}
	}
}

func TestHelpTextUsesSingleDashFlags(t *testing.T) {
	out, _ := runCLI(t, "help advanced")
	if strings.Contains(out, " --") || strings.Contains(out, "[--") {
		t.Fatalf("advanced help mixes --flag style:\n%s", out)
	}
}

func TestInteractiveUnlimitedProfile(t *testing.T) {
	var out bytes.Buffer
	m := cliMenu{reader: bufio.NewReader(strings.NewReader("4\n")), out: &out}
	l, err := m.interactiveProfile(1, true)
	if err != nil {
		t.Fatal(err)
	}
	if l.Pages != 0 || l.Requests != 0 || l.Active != 90 || l.Timeout < 1 {
		t.Fatalf("unlimited profile = %+v, want pages=0 requests=0 active=90", l)
	}
	if err := validateInteractiveLimits(l); err != nil {
		t.Fatalf("unlimited profile must pass validation: %v", err)
	}
	if !strings.Contains(out.String(), "maximum safety cap of 90") {
		t.Fatalf("missing unlimited notice: %q", out.String())
	}
	for auth := 1; auth <= 3; auth++ {
		if err := validateInteractiveLimits(interactiveUnlimited(auth)); err != nil {
			t.Errorf("auth=%d: %v", auth, err)
		}
	}
}

func TestActiveScanUnlimitedArgsRunEveryTest(t *testing.T) {
	l := interactiveUnlimited(1)
	for _, mode := range []int{1, 2} {
		args := strings.Join(interactiveBaseScanArgs(mode, "http://127.0.0.1:8080/", l, "out.json"), " ")
		for _, want := range []string{"-max-pages 0", "-max-requests 100000", "-max-active-requests 90"} {
			if !strings.Contains(args, want) {
				t.Errorf("mode %d unlimited args missing %q: %s", mode, want, args)
			}
		}
	}
	// An explicit finite total is never rewritten.
	args := strings.Join(interactiveBaseScanArgs(1, "http://127.0.0.1:8080/", interactiveLimits{0, 240, 90, 10}, "o.json"), " ")
	if !strings.Contains(args, "-max-requests 240") {
		t.Fatalf("finite request total was changed: %s", args)
	}
}

func TestPassiveScanUnlimitedArgs(t *testing.T) {
	l := interactiveUnlimited(1)
	args := strings.Join(interactiveBaseScanArgs(3, "http://127.0.0.1:8080/", l, "out.json"), " ")
	for _, want := range []string{"-max-pages 0", "-max-requests 0", "-max-active-requests 20"} {
		if !strings.Contains(args, want) {
			t.Errorf("passive unlimited args missing %q: %s", want, args)
		}
	}
	var out bytes.Buffer
	cliRenderScanLaunch(&out, "http://127.0.0.1:8080/", "Passive", "", "out.json", l)
	if !strings.Contains(out.String(), "unlimited pages / unlimited requests") {
		t.Fatalf("launch screen should say unlimited: %q", out.String())
	}
}

// TestScanWizardEscGoesToPreviousStep walks the scan wizard backwards with
// 0 (the scripted equivalent of Esc) and checks each step returns to the one
// before it instead of the main menu. No scan is launched.
func TestScanWizardEscGoesToPreviousStep(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("APPDATA", t.TempDir())
	script := strings.Join([]string{
		"1",                      // main: Full Automatic Scan
		"http://127.0.0.1:8080/", // target
		"yes",                    // loopback authorization
		"1",                      // AUTHENTICATION: none
		"0",                      // SCAN PROFILE: back -> AUTHENTICATION
		"1",                      // AUTHENTICATION: none
		"3",                      // SCAN PROFILE: saved (none) -> stays on SCAN PROFILE
		"1",                      // SCAN PROFILE: default
		"0",                      // REPORT DESTINATION: back -> SCAN PROFILE
		"0",                      // SCAN PROFILE: back -> AUTHENTICATION
		"0",                      // AUTHENTICATION: back -> target prompt
		"",                       // blank target ends the wizard
		"0",                      // main: exit
	}, "\n") + "\n"
	got, out := scriptedV1(t, script)
	if len(got) != 0 {
		t.Fatalf("no command should be dispatched, got %v", got)
	}
	for title, want := range map[string]int{"AUTHENTICATION": 3, "SCAN PROFILE": 4, "REPORT DESTINATION": 1, "Authorized target URL": 2} {
		if n := strings.Count(out, title); n != want {
			t.Errorf("%q shown %d times, want %d", title, n, want)
		}
	}
	if !strings.Contains(out, "No saved profiles yet") {
		t.Error("empty saved-profile list should say so and stay on SCAN PROFILE")
	}
}
