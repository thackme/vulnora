// r2prereq correlates scoped PHP2Shell evidence and a local CGI configuration.
// No network requests, exploit tests, or claims about memory safety are made.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

type result struct {
	VersionSource  string   `json:"version_source"`
	Reason         string   `json:"reason"`
	Unverified     []string `json:"unverified_prerequisites"`
	References     []string `json:"references"`
	AdvisoryID     string   `json:"advisory_id"`
	Runtime        string   `json:"runtime"`
	Version        string   `json:"php_version"`
	VersionStatus  string   `json:"version_status"`
	Prerequisites  string   `json:"prerequisite_status"`
	Exploitability string   `json:"exploitability"`
}
type advisoryReport struct {
	Inputs       []digest `json:"inputs"`
	Schema       int      `json:"schema_version"`
	Requirement  string   `json:"requirement"`
	Decision     string   `json:"decision"`
	ScopedChecks int      `json:"scoped_evidence_checks"`
	Results      []result `json:"results"`
	Pending      []string `json:"pending"`
	Limitations  []string `json:"limitations"`
}
type source struct {
	Path         string `json:"path"`
	Runtime      string `json:"runtime"`
	FixtureFiles int    `json:"verified_fixture_files"`
	Kind         string `json:"kind"`
	SHA256       string `json:"sha256"`
	Checks       int    `json:"passed_checks"`
	Requests     int    `json:"requests"`
}
type area struct {
	Evidence       []string `json:"evidence"`
	Limitations    string   `json:"limitations"`
	ID             string   `json:"id"`
	Classification string   `json:"classification"`
}
type integratedReport struct {
	Schema      int      `json:"schema_version"`
	Requirement string   `json:"requirement"`
	Decision    string   `json:"decision"`
	Sources     []source `json:"sources"`
	Areas       []area   `json:"areas"`
	Pending     []string `json:"pending"`
	Limitations []string `json:"limitations"`
}

// Every status in the review is deliberately limited to what its evidence can support.
type item struct {
	ID             string   `json:"id"`
	Classification string   `json:"classification"`
	Evidence       []string `json:"evidence"`
	Limitations    string   `json:"limitations"`
}
type digest struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}
type output struct {
	Schema      int      `json:"schema_version"`
	Requirement string   `json:"requirement"`
	Decision    string   `json:"decision"`
	Inputs      []digest `json:"inputs"`
	Checks      []item   `json:"checks"`
	Pending     []string `json:"pending"`
	Limitations []string `json:"limitations"`
}

func readStrict[T any](path string) (T, []byte, error) {
	var v T
	b, e := os.ReadFile(path)
	if e != nil {
		return v, nil, e
	}
	d := json.NewDecoder(strings.NewReader(string(b)))
	d.DisallowUnknownFields()
	if e = d.Decode(&v); e != nil {
		return v, nil, e
	}
	var trailing any
	e = d.Decode(&trailing)
	if e == nil {
		return v, nil, errors.New("multiple JSON documents")
	}
	if !errors.Is(e, io.EOF) {
		return v, nil, e
	}
	return v, b, nil
}
func sha(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

var hashPattern = regexp.MustCompile(`^[a-fA-F0-9]{64}$`)

func verifyIntegrated(r integratedReport) error {
	if r.Schema != 1 || r.Requirement != "R2" || r.Decision != "review_required" || len(r.Limitations) == 0 || len(r.Pending) == 0 || len(r.Sources) != 3 {
		return errors.New("invalid integrated report header")
	}
	expected := map[string][2]int{"cli": {10, 4}, "fpm": {12, 12}, "cgi": {10, 9}}
	seen := map[string]bool{}
	for _, s := range r.Sources {
		v, ok := expected[s.Kind]
		if !ok || seen[s.Kind] || s.Checks != v[0] || s.Requests != v[1] || !hashPattern.MatchString(s.SHA256) {
			return fmt.Errorf("invalid integrated source %q", s.Kind)
		}
		seen[s.Kind] = true
	}
	if len(r.Areas) != 6 {
		return errors.New("invalid R2 area count")
	}
	expectedAreas := map[string]bool{"sapi_and_deployment": true, "multipart_session_settings": true, "cgi_argument_handling": true, "persistent_worker_state": true, "memory_corruption": true, "advisory_applicability": true}
	for _, a := range r.Areas {
		if !expectedAreas[a.ID] || strings.TrimSpace(a.Classification) == "" {
			return fmt.Errorf("invalid R2 area %q", a.ID)
		}
		delete(expectedAreas, a.ID)
	}
	if len(expectedAreas) != 0 {
		return errors.New("missing R2 area")
	}
	return nil
}
func verifyAdvisory(r advisoryReport) error {
	if r.Schema != 1 || r.Requirement != "R2" || r.Decision != "review_required" || r.ScopedChecks != 32 || len(r.Results) != 6 || len(r.Pending) == 0 || len(r.Limitations) == 0 {
		return errors.New("invalid advisory report header")
	}
	seen := map[string]bool{}
	for _, a := range r.Results {
		if a.AdvisoryID != "CVE-2026-109618" && a.AdvisoryID != "CVE-2026-109619" {
			return fmt.Errorf("unexpected advisory %s", a.AdvisoryID)
		}
		if a.Runtime != "cli" && a.Runtime != "cgi" && a.Runtime != "fpm" {
			return fmt.Errorf("unexpected runtime %s", a.Runtime)
		}
		k := a.AdvisoryID + "/" + a.Runtime
		if seen[k] || a.Version == "" || a.VersionStatus == "" || a.Prerequisites != "unverified" || a.Exploitability != "not_established" {
			return fmt.Errorf("unverified or malformed advisory record %s", k)
		}
		seen[k] = true
	}
	if len(seen) != 6 {
		return errors.New("missing advisory/runtime record")
	}
	return nil
}
func safeRead(root, rel string) ([]byte, error) {
	// Only read two fixed fixture files, no arbitrary paths provided by user.
	p := filepath.Join(root, rel)
	return os.ReadFile(p)
}
func reconcile(advisoryPath, integratedPath, fixtureRoot string) (output, error) {
	o := output{Schema: 1, Requirement: "R2", Decision: "review_required", Checks: []item{}, Pending: []string{
		"Independently review vendor and distribution patch applicability, including post-release follow-up advisories",
		"Obtain controlled native OOM and stale-global-state evidence for R2 (or document why specific prerequisites cannot be remotely verified)",
		"Review CGI argument processing separately on the actual supported deployment; the Linux fixture does not test Windows codepage behavior",
		"Submit R2 to independent acceptance review; do not mark the v1 scope gate accepted automatically",
	}, Limitations: []string{
		"Local configuration and query processing are not proof of absence of memory corruption, use-after-free, or remote code execution.",
		"Version comparison alone does not prove effective patching or exploitability; follow-up advisories may change patch conclusions.",
		"CVE-2024-4577 concerns Windows-specific PHP-CGI character conversion, not the Linux fixture and not the PHP2Shell CVEs.",
	}}
	ir, ib, e := readStrict[integratedReport](integratedPath)
	if e != nil {
		return o, e
	}
	if e = verifyIntegrated(ir); e != nil {
		return o, e
	}
	ar, ab, e := readStrict[advisoryReport](advisoryPath)
	if e != nil {
		return o, e
	}
	if e = verifyAdvisory(ar); e != nil {
		return o, e
	}
	config, e := safeRead(fixtureRoot, "lighttpd.conf")
	if e != nil {
		return o, e
	}
	dockerfile, e := safeRead(fixtureRoot, "Dockerfile")
	if e != nil {
		return o, e
	}
	o.Inputs = []digest{{Path: filepath.Base(integratedPath), SHA256: sha(ib)}, {Path: filepath.Base(advisoryPath), SHA256: sha(ab)}, {Path: "lab/r2cgi/lighttpd.conf", SHA256: sha(config)}, {Path: "lab/r2cgi/Dockerfile", SHA256: sha(dockerfile)}}
	textConfig := string(config)
	textDocker := string(dockerfile)
	if strings.Contains(textConfig, `cgi.assign`) && strings.Contains(textConfig, `/usr/bin/php-cgi`) && strings.Contains(textDocker, `debian:bookworm-slim`) {
		o.Checks = append(o.Checks, item{ID: "cgi_handler_context", Classification: "linux_cgi_handler_observed", Evidence: []string{"Lighttpd cgi.assign references /usr/bin/php-cgi", "CGI fixture Dockerfile uses Debian Bookworm"}, Limitations: "This establishes configuration only; not an argument-injection exploitability test."})
	} else {
		return o, errors.New("CGI fixture identity does not match required expected configuration")
	}
	if strings.Contains(textDocker, `cgi.force_redirect=0`) {
		o.Checks = append(o.Checks, item{ID: "cgi_redirect_setting", Classification: "lab_only_relaxed_setting", Evidence: []string{"CGI fixture Dockerfile sets cgi.force_redirect=0"}, Limitations: "This is an intentional test fixture setting; do not carry it into production."})
	} else {
		return o, errors.New("expected laboratory CGI redirect setting absent")
	}
	o.Checks = append(o.Checks, item{ID: "windows_cgi_argument_class", Classification: "not_applicable_to_linux_fixture", Evidence: []string{"The provided CGI container runs Debian Linux; Windows codepage conversion is not exercised"}, Limitations: "Do not generalize this to a Windows Apache PHP-CGI deployment or to unrelated CGI argument vulnerabilities."})
	for _, cv := range []string{"CVE-2026-109618", "CVE-2026-109619"} {
		evidence := []string{}
		for _, a := range ar.Results {
			if a.AdvisoryID == cv {
				evidence = append(evidence, fmt.Sprintf("%s PHP %s: %s; prerequisites %s", a.Runtime, a.Version, a.VersionStatus, a.Prerequisites))
			}
		}
		o.Checks = append(o.Checks, item{ID: cv, Classification: "prerequisites_unverified", Evidence: evidence, Limitations: "Native OOM/stale-global exploitability is not established; independently verify follow-up advisories."})
	}
	o.Checks = append(o.Checks, item{ID: "native_state", Classification: "not_assessed", Evidence: []string{"32 scoped CLI/FPM/CGI checks exist in the integrated record"}, Limitations: "Request-local PHP variables, sessions, and worker PIDs are not native state-isolation or memory-safety tests."})
	return o, nil
}
func main() {
	a := flag.String("advisory", "r2-advisory-v09944.json", "R2 advisory report")
	i := flag.String("integrated", "r2-integrated-v09943.json", "R2 integrated evidence")
	f := flag.String("fixture", "lab/r2cgi", "local CGI fixture root")
	outputPath := flag.String("output", "r2-prerequisites-v09945.json", "output evidence report")
	flag.Parse()
	o, e := reconcile(*a, *i, *f)
	if e != nil {
		fmt.Fprintln(os.Stderr, "R2 prerequisite review rejected:", e)
		os.Exit(1)
	}
	b, e := json.MarshalIndent(o, "", "  ")
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	if e = os.WriteFile(*outputPath, append(b, '\n'), 0600); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	fmt.Printf("R2 prerequisites: %s (%d scoped checks; %d review areas); %s\n", o.Decision, 32, len(o.Checks), *outputPath)
}
