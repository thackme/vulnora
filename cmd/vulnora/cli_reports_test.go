package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIReportPreviewRedactsEvidence(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "report.json")
	body := "{\"findings\":[{\"title\":\"Sample reflected input\",\"severity\":\"high\",\"cwe\":\"CWE-79\",\"raw_response_body\":\"TOP_SECRET_BODY\"}],\"observations\":[{}],\"cookie\":\"DO_NOT_PRINT\"}"
	if err := os.WriteFile(file, []byte(body), 0600); err != nil { t.Fatal(err) }
	var out bytes.Buffer
	if err := cliPreviewReport(&out,file); err != nil {t.Fatal(err)}
	for _, want := range []string{"Findings: 1", "Observations: 1", "Sample reflected input", "CWE-79"} {
		if !strings.Contains(out.String(),want){t.Errorf("missing %s: %s",want,out.String())}
	}
	for _, leak := range []string{"TOP_SECRET_BODY","DO_NOT_PRINT"} {
		if strings.Contains(out.String(),leak){t.Errorf("sensitive evidence leaked: %s",leak)}
	}
}

func TestCLIReportPreviewRejectsInvalidAndLargeInputs(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir,"invalid.json")
	if err := os.WriteFile(file, []byte("garbage"),0600);err!=nil{t.Fatal(err)}
	if err := cliPreviewReport(&bytes.Buffer{},file);err==nil {t.Fatal("invalid report accepted")}
	if err := cliPreviewReport(&bytes.Buffer{},filepath.Join(dir,"absent.json"));err==nil {t.Fatal("missing report accepted")}
	if err := cliPreviewReport(&bytes.Buffer{},filepath.Join(dir,"absent.txt"));err==nil {t.Fatal("non-JSON accepted")}
}

func TestCLIReportPreviewStripsTerminalControlCharacters(t *testing.T) {
	out:=cliCleanText("hello\x1b[31m\rWORLD\n")
	if strings.Contains(out,"\x1b")||strings.Contains(out,"\n")||strings.Contains(out,"\r"){t.Fatalf("control characters leaked: %q",out)}
}
