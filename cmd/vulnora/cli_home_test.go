package main

import (
	"bytes"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// scriptedV1 drives the live interactive menu (vulnoraV1Home). Menu entries
// that dispatch a child command (Workflow Library, Doctor / Update) are
// captured here; active scans spawn a real subprocess and are covered by
// focused unit tests of their decision helpers instead.
func scriptedV1(t *testing.T, script string) ([][]string, string) {
	t.Helper()
	var out bytes.Buffer
	var got [][]string
	err := vulnoraV1Home(strings.NewReader(script), &out, true, func(args []string) error {
		got = append(got, append([]string{}, args...))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return got, out.String()
}

func TestCLINoTTYShowsHelpWithoutDispatch(t *testing.T) {
	var out bytes.Buffer
	err := vulnoraV1Home(strings.NewReader("1\n"), &out, false, func([]string) error {
		t.Fatal("noninteractive help must never dispatch")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "vulnora scan -u URL") {
		t.Fatal("missing scan help")
	}
	if strings.Contains(out.String(), "Choose:") {
		t.Fatal("noninteractive invocation requested input")
	}
	for _, banner := range cliBanners {
		if strings.Contains(out.String(), banner) {
			t.Fatal("banner leaked into noninteractive output")
		}
	}
}

func TestCLIInteractiveMainSections(t *testing.T) {
	_, out := scriptedV1(t, "0\n")
	for _, name := range []string{"Full Automatic Scan", "Vulnerability-Based Scan",
		"Passive Scan", "Reports", "Workflow Library", "Doctor / Update"} {
		if !strings.Contains(out, name) {
			t.Fatalf("missing section %s", name)
		}
	}
	foundBanner := false
	for _, banner := range cliBanners {
		if strings.Contains(out, banner) {
			foundBanner = true
		}
	}
	if !foundBanner {
		t.Fatal("interactive mode must show a banner")
	}
}

func TestCLIInteractiveDoctorVersionAndUpdateCheck(t *testing.T) {
	// Doctor / Update is the sixth main-menu entry.
	got, _ := scriptedV1(t, "6\n1\n2\n3\n4\n0\n0\n")
	want := [][]string{{"doctor"}, {"doctor", "-full"}, {"version"}, {"check-update"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestCLIWorkflowInspectionUsesInstalledDefinitions(t *testing.T) {
	// Workflow Library is the fifth main-menu entry.
	got, _ := scriptedV1(t, "5\n1\n2\n0\n0\n")
	if len(got) != 2 {
		t.Fatalf("expected two workflow commands got %v", got)
	}
	if got[0][0] != "plan" || got[0][1] != "-workflows" || got[1][0] != "list" {
		t.Fatalf("unexpected inspection dispatch %v", got)
	}
}

func TestCLIAdvisoryRefreshDispatch(t *testing.T) {
	// Doctor / Update (6) -> Refresh CVE advisory database (8). "no" to force
	// runs a plain refresh; "yes" adds -force.
	got, _ := scriptedV1(t, "6\n8\nno\n0\n0\n")
	if len(got) != 1 || got[0][0] != "advisory-update" || len(got[0]) != 1 {
		t.Fatalf("expected plain advisory-update, got %v", got)
	}
	got, _ = scriptedV1(t, "6\n8\nyes\n0\n0\n")
	if len(got) != 1 || got[0][0] != "advisory-update" || !hasCLIFlag(got[0], "-force") {
		t.Fatalf("expected forced advisory-update, got %v", got)
	}
}

func TestCLIRejectsInvalidTargetsAndValues(t *testing.T) {
	for _, raw := range []string{"", "example.com", "ftp://example.org", "https://user:pass@localhost", "https://example.com/#fragment"} {
		if _, err := cliScanTarget(raw); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
	for _, s := range []string{"A-B", "NAME;echo", "1BAD"} {
		if cliEnvName(s) {
			t.Errorf("accepted bad env %q", s)
		}
	}
	for _, s := range []string{"-5", "100000", "abc"} {
		if _, err := cliBoundedNumber(s, 5, 1, 100); err == nil {
			t.Fatalf("accepted bad budget %q", s)
		}
	}
	for i := 0; i < 20; i++ {
		if x := cliBannerIndex(); x < 0 || x >= len(cliBanners) {
			t.Fatalf("banner index %d", x)
		}
	}
	if _, err := strconv.Atoi("20"); err != nil {
		t.Fatal(err)
	}
}
