package main

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func scriptedCLI(t *testing.T, script string) ([][]string, string) {
	t.Helper()
	var out bytes.Buffer
	var got [][]string
	err := cliHome(strings.NewReader(script), &out, true, func(args []string) error {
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
	err := cliHome(strings.NewReader("1\n"), &out, false, func([]string) error {
		t.Fatal("noninteractive help must never dispatch")
		return nil
	})
	if err != nil { t.Fatal(err) }
	if !strings.Contains(out.String(), "vulnora scan -u URL") { t.Fatal("missing scan help") }
	if strings.Contains(out.String(), "Choose:") { t.Fatal("noninteractive invocation requested input") }
	for _, banner := range cliBanners {
		if strings.Contains(out.String(), banner) { t.Fatal("banner leaked into noninteractive output") }
	}
}

func TestCLIInteractiveSixMainSections(t *testing.T) {
	_, out := scriptedCLI(t, "0\n")
	for _, name := range []string{"New Vulnerability Scan", "Scan Profiles & Settings",
		"Reports & Findings", "Workflows & Vulnerability Coverage",
		"Installation & Updates", "Help & About"} {
		if !strings.Contains(out, name) { t.Fatalf("missing section %s", name) }
	}
	foundBanner := false
	for _, banner := range cliBanners {
		if strings.Contains(out, banner) { foundBanner = true }
	}
	if !foundBanner { t.Fatal("interactive mode must show a banner") }
}

func TestCLIInteractiveDoctorVersionAndUpdateCheck(t *testing.T) {
	got, _ := scriptedCLI(t, "5\n1\n2\n3\n4\n0\n0\n")
	want := [][]string{{"doctor"},{"doctor","-full"},{"version"},{"check-update"}}
	if !reflect.DeepEqual(got, want) { t.Fatalf("got %v want %v", got,want) }
}

func TestCLIQuickScanUsesSafeBudgetsAndAutoDiscovery(t *testing.T) {
	got, _ := scriptedCLI(t, "1\n1\nhttps://127.0.0.1:8080/\n\nyes\n0\n0\n")
	if len(got)!=1 || got[0][0]!="scan" { t.Fatalf("expected scan, got %v",got) }
	args:=got[0]
	for _, s := range []string{"-active","-authorize-lab","-workflow-ids","-workflows","-cookie"} {
		for _, item := range args { if item==s { t.Fatalf("unsafe/unwanted option %s: %v",s,args) } }
	}
	for k,v:=range map[string]string{"-u":"https://127.0.0.1:8080/","-scope":"path","-max-requests":"120","-max-pages":"20"} {
		found:=false
		for i:=0;i+1<len(args);i++ { if args[i]==k && args[i+1]==v {found=true} }
		if !found { t.Fatalf("missing %s %s in %v",k,v,args) }
	}
	if !strings.Contains(strings.Join(args," "),"vulnora-scan-") {t.Fatal("missing automatic report output")}
}

func TestCLIQuickScanCancelledDoesNotDispatch(t *testing.T) {
	got, _ := scriptedCLI(t, "1\n1\nhttps://127.0.0.1:8080/\n\nno\n0\n0\n")
	if len(got)!=0 {t.Fatalf("cancelled scan dispatched: %v",got)}
}

func TestCLICustomActiveRequiresExactApproval(t *testing.T) {
	got, _ := scriptedCLI(t,"1\n2\nhttp://127.0.0.1:8080/\n2\nno\n0\n0\n")
	if len(got)!=0 {t.Fatalf("active scan dispatched without authorization %v",got)}
	got, _ = scriptedCLI(t,"1\n2\nhttp://127.0.0.1:8080/\n2\nAUTHORIZE\n\nyes\n0\n0\n")
	if len(got)!=1 {t.Fatalf("expected approved active scan got %v",got)}
	var active, auth bool
	for _, arg := range got[0] {if arg=="-active" {active=true};if arg=="-authorize-lab" {auth=true}}
	if !active || !auth {t.Fatalf("missing explicit active gates %v",got[0])}
}

func TestCLISettingsApplyToCustomScan(t *testing.T) {
	got, _ := scriptedCLI(t,"2\n1\nhost\n2\n23\n180\n4\nVULNORA_SESSION_COOKIE\n0\n1\n2\nhttp://127.0.0.1:8080/\n1\n\nyes\n0\n0\n")
	if len(got)!=1 {t.Fatalf("expected 1 scan got %v",got)}
	want:=map[string]string{"-scope":"host","-max-pages":"23","-max-requests":"180","-session-cookie-env":"VULNORA_SESSION_COOKIE"}
	for k,v:=range want {
		found:=false;for i:=0;i+1<len(got[0]);i++{if got[0][i]==k && got[0][i+1]==v{found=true}}
		if !found {t.Fatalf("missing %s=%s in %v",k,v,got[0])}
	}
}

func TestCLIArrowKeyAndNumberShortcuts(t *testing.T) {
	// Simulated ANSI down arrow then Enter selects section 2, then Esc returns.
	_, out := scriptedCLI(t, "\x1b[B\n\n\x1b\n0\n")
	if !strings.Contains(out,"SCAN PROFILES & SETTINGS") {t.Fatalf("arrow selection did not enter settings: %s",out)}
}

func TestCLIWorkflowInspectionUsesInstalledDefinitions(t *testing.T) {
	got, _ := scriptedCLI(t,"4\n1\n2\n0\n0\n")
	if len(got)!=2 {t.Fatalf("expected two workflow commands got %v",got)}
	if got[0][0]!="plan" || got[0][1]!="-workflows" || got[1][0]!="list" {
		t.Fatalf("unexpected inspection dispatch %v",got)
	}
}

func TestCLIReportsOfflineOnly(t *testing.T) {
	dir:=t.TempDir()
	source:=filepath.Join(dir,"scan.json")
	if err:=os.WriteFile(source,[]byte("{}"),0600);err!=nil{t.Fatal(err)}
	got,_:=scriptedCLI(t,"3\n3\n"+source+"\n0\n0\n")
	if len(got)!=1||got[0][0]!="evidence-report" {t.Fatalf("unexpected report dispatch %v",got)}
	for _,s:=range got[0] {
		if s=="-active"||s=="scan" {t.Fatalf("reporting must be offline: %v",got)}
	}
}

func TestCLIRejectsInvalidTargetsAndValues(t *testing.T) {
	for _, raw := range []string{"", "example.com","ftp://example.org","https://user:pass@localhost","https://example.com/#fragment"} {
		if _,err:=cliScanTarget(raw);err==nil {t.Errorf("accepted %q",raw)}
	}
	for _,s:=range []string{"A-B","NAME;echo","1BAD"} {if cliEnvName(s) {t.Errorf("accepted bad env %q",s)}}
	for _,s:=range []string{"-5","100000","abc"} {
		if _,err:=cliBoundedNumber(s,5,1,100);err==nil {t.Fatalf("accepted bad budget %q",s)}
	}
	for i:=0;i<20;i++ {if x:=cliBannerIndex();x<0||x>=len(cliBanners){t.Fatalf("banner index %d",x)}}
	if _,err:=strconv.Atoi("20");err!=nil {t.Fatal(err)}
}
