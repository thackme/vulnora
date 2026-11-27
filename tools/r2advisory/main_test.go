package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fixtureIntegrated() integrated {
	i := integrated{Schema: 1, Requirement: "R2", Decision: "review_required", Limitations: []string{"scoped"}, Pending: []string{"review"}}
	for _, s := range []source{{Kind: "cli", SHA256: strings.Repeat("a", 64), Checks: 10, Requests: 4}, {Kind: "fpm", SHA256: strings.Repeat("b", 64), Checks: 12, Requests: 12}, {Kind: "cgi", SHA256: strings.Repeat("c", 64), Checks: 10, Requests: 9}} {
		i.Sources = append(i.Sources, s)
	}
	for _, id := range []string{"sapi_and_deployment", "multipart_session_settings", "cgi_argument_handling", "persistent_worker_state", "memory_corruption", "advisory_applicability"} {
		i.Areas = append(i.Areas, area{ID: id, Classification: "unverified"})
	}
	return i
}
func TestRejectIncompleteIntegration(t *testing.T) {
	i := fixtureIntegrated()
	if e := checkIntegrated(i); e != nil {
		t.Fatal(e)
	}
	i.Sources[1].Checks = 11
	if e := checkIntegrated(i); e == nil {
		t.Fatal("accepted invalid report")
	}
}
func TestRejectVersionsAndDuplicate(t *testing.T) {
	v := versionFile{Schema: 1, Versions: []versionInput{{"cgi", "8.2.36", "cli", "observed"}}}
	if _, e := checkVersions(v); e != nil {
		t.Fatal(e)
	}
	v.Versions = append(v.Versions, v.Versions[0])
	if _, e := checkVersions(v); e == nil {
		t.Fatal("accepted duplicate")
	}
	v.Versions = v.Versions[:1]
	v.Versions[0].Version = "8.2"
	if _, e := checkVersions(v); e == nil {
		t.Fatal("accepted incomplete version")
	}
}
func TestStrictJSON(t *testing.T) {
	p := filepath.Join(t.TempDir(), "bad.json")
	os.WriteFile(p, []byte(`{"schema_version":1,"surprise":1}`), 0600)
	if _, _, e := decodeStrict[versionFile](p); e == nil {
		t.Fatal("accepted unknown fields")
	}
}
func TestConservativeCorrelation(t *testing.T) {
	dir := t.TempDir()
	put := func(name string, v any) string {
		p := filepath.Join(dir, name)
		b, _ := json.Marshal(v)
		if e := os.WriteFile(p, b, 0600); e != nil {
			t.Fatal(e)
		}
		return p
	}
	i := put("integrated.json", fixtureIntegrated())
	v := put("versions.json", versionFile{Schema: 1, Versions: []versionInput{{"cgi", "8.2.36", "operator observed", "CGI runtime.php"}}})
	db := put("catalog.json", map[string]any{"schema_version": 1, "updated_at": "2026-11-23", "advisories": []any{map[string]any{"id": "CVE-2026-99999", "title": "synthetic test only", "category": "php", "severity": "high", "summary": "test", "fixed_versions": map[string]string{"8.2": "8.2.37"}, "supported_branches": []string{"8.2"}, "prerequisites": []string{"synthetic CGI prerequisite"}, "references": []string{"https://example.com/test"}, "remediation": "review"}}})
	r, e := reconcile(i, v, db)
	if e != nil {
		t.Fatal(e)
	}
	if r.Decision != "review_required" || r.ScopedEvidenceChecks != 32 || len(r.Results) != 3 {
		t.Fatalf("unexpected report %+v", r)
	}
	for _, x := range r.Results {
		if x.Exploitability != "not_established" || x.PrerequisiteStatus != "unverified" {
			t.Fatalf("false confirmation: %+v", x)
		}
	}
}

// Regression: preserve strict decoding of the real v0.99.43 integration report
// format, including source provenance and area evidence metadata.
func TestIntegratedReportActualSchema(t *testing.T) {
	i := fixtureIntegrated()
	for n := range i.Sources {
		i.Sources[n].Path = "r2-source.json"
		i.Sources[n].Runtime = "test runtime"
		i.Sources[n].FixtureFiles = n + 1
	}
	for n := range i.Areas {
		i.Areas[n].Evidence = []string{"verified scoped test"}
		i.Areas[n].Limitations = "not an exploitability confirmation"
	}
	p := filepath.Join(t.TempDir(), "integrated.json")
	b, err := json.Marshal(i)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, b, 0600); err != nil {
		t.Fatal(err)
	}
	decoded, _, err := decodeStrict[integrated](p)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkIntegrated(decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Sources[0].Path != "r2-source.json" || decoded.Areas[0].Evidence[0] != "verified scoped test" {
		t.Fatal("lost report provenance")
	}
}
