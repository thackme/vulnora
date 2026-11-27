package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRejectIncompleteReports(t *testing.T) {
	dir := t.TempDir()
	_, err := integrate(map[string]string{}, map[string]string{"cli": "lab/r2", "fpm": "lab/r2fpm", "cgi": "lab/r2cgi"}, dir)
	if err == nil || !strings.Contains(err.Error(), "missing cli") {
		t.Fatalf("expected missing input rejection, got %v", err)
	}
}
func TestRejectTamperedFixture(t *testing.T) {
	dir := t.TempDir()
	if e := os.WriteFile(filepath.Join(dir, "index.php"), []byte("source"), 0600); e != nil {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(hash([]byte("different")))
	r := Input{Schema: 1, Requirement: "R2", Decision: "passed_scoped", Fixture: "localhost_php_cli_server", Requests: 4, FixtureSHA: raw, Limitations: []string{"scope"}}
	for _, id := range requiredIDs("cli", "") {
		r.Checks = append(r.Checks, Check{ID: id, Status: "passed", Detail: "control"})
	}
	_, _, err := validate(r, "cli", dir)
	if err == nil || !strings.Contains(err.Error(), "hash mismatch") {
		t.Fatalf("expected hash error, got %v", err)
	}
}
func TestRejectFailedOrDuplicateChecks(t *testing.T) {
	c := make([]Check, 10)
	for i := range c {
		c[i] = Check{ID: string(rune('a' + i)), Status: "passed", Detail: "control"}
	}
	if e := verifyChecks(c, 10, "cli"); e != nil {
		t.Fatal(e)
	}
	c[0].Status = "failed"
	if e := verifyChecks(c, 10, "cli"); e == nil {
		t.Fatal("failed check accepted")
	}
	c[0].Status = "passed"
	c[0].ID = c[1].ID
	if e := verifyChecks(c, 10, "cli"); e == nil {
		t.Fatal("duplicate accepted")
	}
}
func TestRejectFalseFPMIdentity(t *testing.T) {
	r := Input{Schema: 1, Requirement: "R2", Decision: "passed_scoped", Runtime: "php-fpm behind nginx", Requests: 12, Limitations: []string{"scope"}}
	_, _, e := validate(r, "fpm", t.TempDir())
	if e == nil {
		t.Fatal("empty FPM modes accepted")
	}
}
func TestRejectCGIWrongSAPI(t *testing.T) {
	r := Input{Schema: 1, Requirement: "R2", Decision: "passed_scoped", Runtime: "php-fpm behind nginx", Requests: 9, Limitations: []string{"scope"}}
	_, _, e := validate(r, "cgi", t.TempDir())
	if e == nil {
		t.Fatal("FPM accepted as CGI")
	}
}
func TestRejectBadJSON(t *testing.T) {
	p := filepath.Join(t.TempDir(), "invalid.json")
	os.WriteFile(p, []byte(`{"schema_version":1} {"a":1}`), 0600)
	_, _, e := readReport(p)
	if e == nil {
		t.Fatal("multiple JSON documents accepted")
	}
}

// A real v0.99.41 FPM report includes worker_pids in each mode.
// Keep strict JSON decoding while accepting that evidence field.
func TestFPMWorkerPIDSchema(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "fpm.json")
	input := `{"schema_version":1,"requirement":"R2","decision":"passed_scoped","runtime":"php-fpm behind nginx (local Docker fixture)","requests":12,"modes":[{"mode":"restricted","sapi":"fpm-fcgi","distinct_workers_observed":3,"worker_pids":[9,8,7],"checks":[]}],"limitations":["lab only"]}`
	if err := os.WriteFile(p, []byte(input), 0600); err != nil {
		t.Fatal(err)
	}
	r, _, err := readReport(p)
	if err != nil {
		t.Fatalf("valid FPM report rejected: %v", err)
	}
	if len(r.Modes) != 1 || len(r.Modes[0].WorkerPIDs) != 3 {
		t.Fatalf("worker evidence not decoded: %+v", r.Modes)
	}
}
