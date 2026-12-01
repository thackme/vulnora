package main

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
)

func TestCLINoTTYShowsHelpWithoutDispatch(t *testing.T) {
	var out bytes.Buffer
	err := cliHome(strings.NewReader("1\n"), &out, false, func([]string) error {
		t.Fatal("noninteractive help must never dispatch")
		return nil
	})
	if err != nil { t.Fatal(err) }
	if !strings.Contains(out.String(), "vulnora scan -u URL") { t.Fatal("missing scan help") }
	if strings.Contains(out.String(), "Choose:") { t.Fatal("noninteractive invocation requested input") }
}

func TestCLIInteractiveDoctorAndVersion(t *testing.T) {
	var out bytes.Buffer
	var got [][]string
	err := cliHome(strings.NewReader("2\n3\n4\n0\n"), &out, true, func(args []string) error {
		got = append(got, append([]string(nil),args...))
		return nil
	})
	if err != nil {t.Fatal(err)}
	want := [][]string{{"doctor"},{"doctor","-full"},{"version"}}
	if !reflect.DeepEqual(got,want) {t.Fatalf("got %v want %v",got,want)}
}

func TestCLIScanOnlyPassesPassiveArguments(t *testing.T) {
	var got [][]string
	err := cliHome(strings.NewReader("1\nhttps://127.0.0.1:8080/\n0\n"), &bytes.Buffer{}, true, func(args []string) error {
		got = append(got, append([]string(nil),args...))
		return nil
	})
	if err != nil {t.Fatal(err)}
	want := [][]string{{"scan","-u","https://127.0.0.1:8080/"}}
	if !reflect.DeepEqual(got,want) {t.Fatalf("got %v want %v",got,want)}
}

func TestCLIRejectsInvalidTarget(t *testing.T) {
	for _, raw := range []string{"", "example.com", "ftp://example.org", "https://user:pass@localhost"} {
		if _,err:=cliScanTarget(raw);err==nil {t.Errorf("unexpected acceptance of %q",raw)}
	}
}
