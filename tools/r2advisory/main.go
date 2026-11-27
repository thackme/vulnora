// r2advisory correlates R2 scoped lab evidence with the existing curated
// PHP advisory catalog. It never sends requests or claims exploitation.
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
	"sort"
	"strings"

	"github.com/YOUR_USERNAME/php-assessment/internal/advisory"
)

type source struct {
	Kind         string `json:"kind"`
	Path         string `json:"path"`
	FixtureFiles int    `json:"verified_fixture_files"`
	Runtime      string `json:"runtime"`
	SHA256       string `json:"sha256"`
	Checks       int    `json:"passed_checks"`
	Requests     int    `json:"requests"`
}
type area struct {
	ID             string   `json:"id"`
	Classification string   `json:"classification"`
	Evidence       []string `json:"evidence"`
	Limitations    string   `json:"limitations"`
}
type integrated struct {
	Schema      int      `json:"schema_version"`
	Requirement string   `json:"requirement"`
	Decision    string   `json:"decision"`
	Sources     []source `json:"sources"`
	Areas       []area   `json:"areas"`
	Pending     []string `json:"pending"`
	Limitations []string `json:"limitations"`
}
type versionInput struct {
	Runtime     string `json:"runtime"`
	Version     string `json:"php_version"`
	Source      string `json:"source"`
	EvidenceRef string `json:"evidence_ref"`
}
type versionFile struct {
	Schema   int            `json:"schema_version"`
	Versions []versionInput `json:"versions"`
}
type applicability struct {
	AdvisoryID         string   `json:"advisory_id"`
	Runtime            string   `json:"runtime"`
	Version            string   `json:"php_version,omitempty"`
	VersionSource      string   `json:"version_source,omitempty"`
	VersionStatus      string   `json:"version_status"`
	PrerequisiteStatus string   `json:"prerequisite_status"`
	Exploitability     string   `json:"exploitability"`
	Reason             string   `json:"reason"`
	Unverified         []string `json:"unverified_prerequisites,omitempty"`
	References         []string `json:"references"`
}
type digest struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}
type report struct {
	Schema               int             `json:"schema_version"`
	Requirement          string          `json:"requirement"`
	Decision             string          `json:"decision"`
	Inputs               []digest        `json:"inputs"`
	ScopedEvidenceChecks int             `json:"scoped_evidence_checks"`
	Results              []applicability `json:"results"`
	Pending              []string        `json:"pending"`
	Limitations          []string        `json:"limitations"`
}

var shaRE = regexp.MustCompile(`^[a-fA-F0-9]{64}$`)

func decodeStrict[T any](path string) (T, []byte, error) {
	var obj T
	b, e := os.ReadFile(path)
	if e != nil {
		return obj, nil, e
	}
	d := json.NewDecoder(strings.NewReader(string(b)))
	d.DisallowUnknownFields()
	if e = d.Decode(&obj); e != nil {
		return obj, nil, e
	}
	var extra any
	e = d.Decode(&extra)
	if e == nil {
		return obj, nil, errors.New("multiple JSON documents")
	}
	if !errors.Is(e, io.EOF) {
		return obj, nil, e
	}
	return obj, b, nil
}
func digestOf(path string, b []byte) digest {
	h := sha256.Sum256(b)
	return digest{Path: filepath.Base(path), SHA256: hex.EncodeToString(h[:])}
}
func checkIntegrated(i integrated) error {
	if i.Schema != 1 || i.Requirement != "R2" || i.Decision != "review_required" || len(i.Limitations) == 0 || len(i.Pending) == 0 || len(i.Sources) != 3 {
		return errors.New("invalid R2 integrated report header or sources")
	}
	counts := map[string]int{"cli": 10, "fpm": 12, "cgi": 10}
	req := map[string]int{"cli": 4, "fpm": 12, "cgi": 9}
	seen := map[string]bool{}
	for _, s := range i.Sources {
		if seen[s.Kind] || counts[s.Kind] == 0 || s.Checks != counts[s.Kind] || s.Requests != req[s.Kind] || !shaRE.MatchString(s.SHA256) {
			return fmt.Errorf("invalid R2 source %q", s.Kind)
		}
		seen[s.Kind] = true
	}
	required := map[string]bool{"sapi_and_deployment": true, "multipart_session_settings": true, "cgi_argument_handling": true, "persistent_worker_state": true, "memory_corruption": true, "advisory_applicability": true}
	if len(i.Areas) != len(required) {
		return errors.New("unexpected R2 area count")
	}
	for _, a := range i.Areas {
		if !required[a.ID] || a.Classification == "" {
			return fmt.Errorf("invalid area %q", a.ID)
		}
		delete(required, a.ID)
	}
	if len(required) != 0 {
		return errors.New("missing R2 areas")
	}
	return nil
}
func checkVersions(v versionFile) (map[string]versionInput, error) {
	if v.Schema != 1 {
		return nil, errors.New("unsupported version evidence schema")
	}
	out := map[string]versionInput{}
	for _, x := range v.Versions {
		if x.Runtime != "cgi" && x.Runtime != "fpm" && x.Runtime != "cli" {
			return nil, fmt.Errorf("unknown runtime %q", x.Runtime)
		}
		if _, ok := out[x.Runtime]; ok {
			return nil, fmt.Errorf("duplicate runtime %q", x.Runtime)
		}
		if _, e := advisory.ParseVersion(x.Version); e != nil {
			return nil, fmt.Errorf("%s: %w", x.Runtime, e)
		}
		if strings.TrimSpace(x.Source) == "" || strings.TrimSpace(x.EvidenceRef) == "" {
			return nil, fmt.Errorf("missing version provenance for %s", x.Runtime)
		}
		out[x.Runtime] = x
	}
	return out, nil
}
func reconcile(integratedPath, versionsPath, catalogPath string) (report, error) {
	o := report{Schema: 1, Requirement: "R2", Decision: "review_required", Inputs: []digest{}, Results: []applicability{}, Pending: []string{
		"Verify advisories against PHP vendor bulletins and distro backport records for the tested deployments",
		"Provide CGI argument-processing specific controls and reviewed findings",
		"Provide native memory and stale-state positive/negative controls under an authorized environment",
		"Obtain independent R2 review and update v1scope only after all acceptance criteria are met",
	}, Limitations: []string{
		"Upstream fixed version comparison is not proof of deployment vulnerability or exploitability.",
		"Distro PHP builds may contain backported fixes; catalog metadata requires vendor verification.",
		"CGI/FPM/CLI fixtures are isolated demonstrations and cannot prove native-memory safety.",
		"Version evidence is operator supplied; source references are not independently authenticated by this tool.",
	}}
	i, ib, e := decodeStrict[integrated](integratedPath)
	if e != nil {
		return o, e
	}
	if e = checkIntegrated(i); e != nil {
		return o, e
	}
	v, vb, e := decodeStrict[versionFile](versionsPath)
	if e != nil {
		return o, e
	}
	observed, e := checkVersions(v)
	if e != nil {
		return o, e
	}
	db, e := advisory.Load(catalogPath)
	if e != nil {
		return o, e
	}
	cb, e := os.ReadFile(catalogPath)
	if e != nil {
		return o, e
	}
	o.Inputs = []digest{digestOf(integratedPath, ib), digestOf(versionsPath, vb), digestOf(catalogPath, cb)}
	o.ScopedEvidenceChecks = 32
	for _, runtime := range []string{"cli", "fpm", "cgi"} {
		vi := observed[runtime]
		results := advisory.Evaluate(db, vi.Version, vi.Source)
		curated := map[string]bool{}
		for _, a := range db.Advisories {
			curated[a.ID] = true
		}
		for _, r := range results {
			if !curated[r.ID] {
				continue
			}
			unverified := append([]string{}, r.ConditionsUnverified...)
			if r.VersionStatus != "upstream_affected_range" {
				for _, a := range db.Advisories {
					if a.ID == r.ID {
						unverified = append(unverified, a.Prerequisites...)
						break
					}
				}
			}
			reason := r.Reason
			if vi.Version == "" {
				reason = "No exact runtime patch version was supplied. " + reason
			}
			if vi.Version != "" {
				reason += "; operator provenance: " + vi.EvidenceRef
			}
			o.Results = append(o.Results, applicability{AdvisoryID: r.ID, Runtime: runtime, Version: vi.Version, VersionSource: vi.Source, VersionStatus: r.VersionStatus, PrerequisiteStatus: "unverified", Exploitability: "not_established", Reason: reason, Unverified: unverified, References: r.References})
		}
	}
	sort.Slice(o.Results, func(i, j int) bool {
		if o.Results[i].AdvisoryID == o.Results[j].AdvisoryID {
			return o.Results[i].Runtime < o.Results[j].Runtime
		}
		return o.Results[i].AdvisoryID < o.Results[j].AdvisoryID
	})
	return o, nil
}
func run(integratedPath, versionsPath, catalogPath, output string) error {
	o, e := reconcile(integratedPath, versionsPath, catalogPath)
	if e != nil {
		return e
	}
	b, e := json.MarshalIndent(o, "", "  ")
	if e != nil {
		return e
	}
	if e = os.WriteFile(output, append(b, '\n'), 0600); e != nil {
		return e
	}
	fmt.Printf("R2 advisory correlation: %s (%d scoped checks, %d curated runtime-applicability records); %s\n", o.Decision, o.ScopedEvidenceChecks, len(o.Results), output)
	return nil
}
func main() {
	integratedPath := flag.String("integrated", "r2-integrated-v09943.json", "verified R2 integration report")
	versionsPath := flag.String("versions", "release/r2-runtime-versions.json", "runtime versions with provenance")
	catalogPath := flag.String("catalog", "intelligence/php-advisories.json", "existing curated PHP intelligence catalog")
	output := flag.String("output", "r2-advisory-v09944.json", "output correlation JSON")
	flag.Parse()
	if e := run(*integratedPath, *versionsPath, *catalogPath, *output); e != nil {
		fmt.Fprintln(os.Stderr, "R2 advisory correlation rejected:", e)
		os.Exit(1)
	}
}
