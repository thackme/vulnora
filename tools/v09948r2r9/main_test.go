package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func sample() Inventory {
	var x Inventory
	x.Schema = "v09948-r2-r9-runtime-signals-v1"
	x.Provenance = "windows_xampp_php_cli_and_apache_config_indicators"
	x.CLI.Version = "8.2.12"
	x.CLI.SAPI = "cli"
	x.CLI.OS = "Windows"
	x.Apache.ConfigCount = 3
	x.Apache.Module = true
	x.Apache.Processes = 2
	x.CLI.Settings = map[string]string{"expose_php": "1", "display_errors": "0"}
	return x
}
func TestNoPHPInfo(t *testing.T) {
	x := sample()
	r, e := review(x, []byte(`{}`), nil, nil)
	if e != nil || r.Decision != "review_required" {
		t.Fatalf("%+v %v", r, e)
	}
	for _, c := range r.Checks {
		if c.Name == "phpinfo_guest" && c.Status != "not_assessed" {
			t.Fatal(c)
		}
	}
}
func TestEvidenceStrict(t *testing.T) {
	x := sample()
	var ev Evidence
	e := json.Unmarshal([]byte(`{"checks":[{"area":"R9","name":"phpinfo_guest","status":"exposure_candidate","http_status":200,"detail":"unauthenticated HTTP 200; 5/5 PHP-info structural markers; values withheld"}]}`), &ev)
	if e != nil {
		t.Fatal(e)
	}
	r, e := review(x, []byte(`{}`), &ev, []byte(`evidence`))
	if e != nil {
		t.Fatal(e)
	}
	ok := false
	for _, c := range r.Checks {
		if c.Name == "phpinfo_guest" && c.Status == "exposure_candidate" {
			ok = true
		}
	}
	if !ok {
		t.Fatalf("%+v", r)
	}
}
func TestFalsePositiveRejected(t *testing.T) {
	x := sample()
	var ev Evidence
	_ = json.Unmarshal([]byte(`{"checks":[{"area":"R9","name":"phpinfo_guest","status":"exposure_candidate","http_status":302,"detail":"5/5 PHP-info structural markers"}]}`), &ev)
	r, _ := review(x, nil, &ev, nil)
	for _, c := range r.Checks {
		if c.Name == "phpinfo_guest" && c.Status == "exposure_candidate" {
			t.Fatal(c)
		}
	}
}
func TestRejectInvalidInventory(t *testing.T) {
	x := sample()
	x.CLI.SAPI = "apache2handler"
	_, e := review(x, nil, nil, nil)
	if e == nil {
		t.Fatal("expected error")
	}
}
func TestBOMJSON(t *testing.T) {
	var x Inventory
	b := append([]byte{0xef, 0xbb, 0xbf}, []byte(`{"schema":"test"}`)...)
	if e := decode(b, &x); e != nil || !strings.EqualFold(x.Schema, "test") {
		t.Fatal(e)
	}
}
