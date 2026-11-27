package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fakeReports(t *testing.T) (string, string, string) {
	t.Helper()
	dir := t.TempDir()
	fixture := filepath.Join(dir, "cgi")
	if e := os.MkdirAll(fixture, 0700); e != nil {
		t.Fatal(e)
	}
	os.WriteFile(filepath.Join(fixture, "lighttpd.conf"), []byte(`cgi.assign = ( ".php" => "/usr/bin/php-cgi" )`), 0600)
	os.WriteFile(filepath.Join(fixture, "Dockerfile"), []byte("FROM debian:bookworm-slim\nRUN printf 'cgi.force_redirect=0'\n"), 0600)
	ir := integratedReport{Schema: 1, Requirement: "R2", Decision: "review_required", Limitations: []string{"limited"}, Pending: []string{"review"}}
	for _, s := range []source{{Kind: "cli", SHA256: strings.Repeat("a", 64), Checks: 10, Requests: 4}, {Kind: "fpm", SHA256: strings.Repeat("b", 64), Checks: 12, Requests: 12}, {Kind: "cgi", SHA256: strings.Repeat("c", 64), Checks: 10, Requests: 9}} {
		ir.Sources = append(ir.Sources, s)
	}
	for _, id := range []string{"sapi_and_deployment", "multipart_session_settings", "cgi_argument_handling", "persistent_worker_state", "memory_corruption", "advisory_applicability"} {
		ir.Areas = append(ir.Areas, area{ID: id, Classification: "unverified"})
	}
	ar := advisoryReport{Schema: 1, Requirement: "R2", Decision: "review_required", ScopedChecks: 32, Pending: []string{"review"}, Limitations: []string{"limited"}}
	for _, cv := range []string{"CVE-2026-109618", "CVE-2026-109619"} {
		for _, runtime := range []string{"cli", "fpm", "cgi"} {
			ar.Results = append(ar.Results, result{AdvisoryID: cv, Runtime: runtime, Version: "8.3.37", VersionStatus: "upstream_fixed_range", Prerequisites: "unverified", Exploitability: "not_established"})
		}
	}
	write := func(name string, v any) string {
		b, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		p := filepath.Join(dir, name)
		if e = os.WriteFile(p, b, 0600); e != nil {
			t.Fatal(e)
		}
		return p
	}
	return write("advisory.json", ar), write("integrated.json", ir), fixture
}
func TestScopedReview(t *testing.T) {
	a, i, f := fakeReports(t)
	o, e := reconcile(a, i, f)
	if e != nil {
		t.Fatal(e)
	}
	if o.Decision != "review_required" || len(o.Checks) != 6 || len(o.Inputs) != 4 {
		t.Fatalf("invalid report %+v", o)
	}
	for _, x := range o.Checks {
		if x.Classification == "confirmed_exploitable" {
			t.Fatal("fabricated exploit confirmation")
		}
	}
}
func TestRejectFakeExploitability(t *testing.T) {
	a, i, f := fakeReports(t)
	var r advisoryReport
	b, _ := os.ReadFile(a)
	json.Unmarshal(b, &r)
	r.Results[0].Exploitability = "confirmed"
	b, _ = json.Marshal(r)
	os.WriteFile(a, b, 0600)
	if _, e := reconcile(a, i, f); e == nil {
		t.Fatal("accepted unsupported exploitability")
	}
}
func TestRejectMissingVersion(t *testing.T) {
	a, i, f := fakeReports(t)
	var r advisoryReport
	b, _ := os.ReadFile(a)
	json.Unmarshal(b, &r)
	r.Results[0].Version = ""
	b, _ = json.Marshal(r)
	os.WriteFile(a, b, 0600)
	if _, e := reconcile(a, i, f); e == nil {
		t.Fatal("accepted missing exact PHP version")
	}
}
func TestRejectDuplicateCVERecord(t *testing.T) {
	a, i, f := fakeReports(t)
	var r advisoryReport
	b, _ := os.ReadFile(a)
	json.Unmarshal(b, &r)
	r.Results[0].Runtime = "fpm"
	b, _ = json.Marshal(r)
	os.WriteFile(a, b, 0600)
	if _, e := reconcile(a, i, f); e == nil {
		t.Fatal("accepted duplicate runtime")
	}
}
func TestRejectUnknownField(t *testing.T) {
	a, i, f := fakeReports(t)
	b, _ := os.ReadFile(a)
	b = append(b[:len(b)-1], []byte(`,"unexpected":1}`)...)
	os.WriteFile(a, b, 0600)
	if _, e := reconcile(a, i, f); e == nil {
		t.Fatal("accepted unknown schema field")
	}
}
func TestRejectCGIConfigurationMismatch(t *testing.T) {
	a, i, f := fakeReports(t)
	os.WriteFile(filepath.Join(f, "lighttpd.conf"), []byte("server.port = 8080"), 0600)
	if _, e := reconcile(a, i, f); e == nil {
		t.Fatal("accepted non CGI handler")
	}
}
func TestRejectInvalidIntegratedReport(t *testing.T) {
	a, i, f := fakeReports(t)
	var r integratedReport
	b, _ := os.ReadFile(i)
	json.Unmarshal(b, &r)
	r.Sources[0].Checks = 9
	b, _ = json.Marshal(r)
	os.WriteFile(i, b, 0600)
	if _, e := reconcile(a, i, f); e == nil {
		t.Fatal("accepted invalid check total")
	}
}

// Regression: the real v0.99.43 and v0.99.44 reports include provenance
// fields that the strict v0.99.45 decoder must recognize, not silently drop.
func TestRealReportSchemaCompatibility(t *testing.T) {
	a, i, f := fakeReports(t)
	var ir integratedReport
	b, err := os.ReadFile(i)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &ir); err != nil {
		t.Fatal(err)
	}
	ir.Sources[0].Path = "r2-lab-v09940.json"
	ir.Sources[0].Runtime = "PHP CLI server"
	ir.Sources[0].FixtureFiles = 1
	ir.Areas[0].Evidence = []string{"verified fixture"}
	ir.Areas[0].Limitations = "scope limited"
	b, _ = json.Marshal(ir)
	if err := os.WriteFile(i, b, 0600); err != nil {
		t.Fatal(err)
	}
	var ar advisoryReport
	b, err = os.ReadFile(a)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &ar); err != nil {
		t.Fatal(err)
	}
	ar.Inputs = []digest{{Path: "r2-integrated-v09943.json", SHA256: strings.Repeat("d", 64)}}
	ar.Results[0].VersionSource = "operator_observed_cli_version"
	ar.Results[0].Reason = "catalog version comparison"
	ar.Results[0].Unverified = []string{"native state"}
	ar.Results[0].References = []string{"https://www.php.net/"}
	b, _ = json.Marshal(ar)
	if err := os.WriteFile(a, b, 0600); err != nil {
		t.Fatal(err)
	}
	o, err := reconcile(a, i, f)
	if err != nil {
		t.Fatalf("valid report rejected: %v", err)
	}
	if o.Decision != "review_required" || len(o.Checks) != 6 {
		t.Fatalf("unexpected result: %+v", o)
	}
}
