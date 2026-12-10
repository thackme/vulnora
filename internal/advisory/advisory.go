// Package advisory evaluates version applicability of curated, local PHP advisories.
// It does not send network requests or attempt exploitation.
package advisory

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

type Database struct {
	PublishedCVSS         map[string]CVSSRating `json:"published_cvss,omitempty"`
	LastSuccessfulRefresh string                `json:"last_successful_refresh,omitempty"`
	Discovered            []DiscoveredRecord    `json:"discovered_advisories,omitempty"`
	SchemaVersion         int                   `json:"schema_version"`
	UpdatedAt             string                `json:"updated_at"`
	Advisories            []Record              `json:"advisories"`
}
type CVSSRating struct {
	Version string  `json:"version"`
	Vector  string  `json:"vector"`
	Score   float64 `json:"score"`
	Source  string  `json:"source"`
}
type Record struct {
	CVSS              *CVSSRating       `json:"cvss,omitempty"`
	ID                string            `json:"id"`
	Title             string            `json:"title"`
	Category          string            `json:"category"`
	Severity          string            `json:"severity"`
	Summary           string            `json:"summary"`
	FixedVersions     map[string]string `json:"fixed_versions"`
	SupportedBranches []string          `json:"supported_branches"`
	Prerequisites     []string          `json:"prerequisites"`
	References        []string          `json:"references"`
	Remediation       string            `json:"remediation"`
	// CWE and OWASP are optional advisory-declared weakness labels. They
	// describe the published advisory, not additional proof about a target.
	CWE   string `json:"cwe,omitempty"`
	OWASP string `json:"owasp,omitempty"`
}
type Assessment struct {
	CVSS                 *CVSSRating `json:"cvss,omitempty"`
	ID                   string      `json:"id"`
	Title                string      `json:"title"`
	Category             string      `json:"category"`
	Severity             string      `json:"severity"`
	Version              string      `json:"observed_version,omitempty"`
	VersionSource        string      `json:"version_source,omitempty"`
	VersionStatus        string      `json:"version_status"`
	ExposureStatus       string      `json:"exposure_status"`
	Confidence           string      `json:"confidence"`
	Reason               string      `json:"reason"`
	ConditionsUnverified []string    `json:"conditions_unverified,omitempty"`
	References           []string    `json:"references"`
	Remediation          string      `json:"remediation"`
	R2Signals            []string    `json:"r2_signals,omitempty"`
	CWE                  string      `json:"cwe,omitempty"`
	OWASP                string      `json:"owasp,omitempty"`
}

var versionRE = regexp.MustCompile(`^(?:PHP/|PHP\s+)?(\d+)\.(\d+)\.(\d+)$`)
var cveRE = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)
var cweIDRE = regexp.MustCompile(`^CWE-\d{1,5}$`)

func ParseVersion(raw string) ([3]int, error) {
	m := versionRE.FindStringSubmatch(strings.TrimSpace(raw))
	if m == nil {
		return [3]int{}, errors.New("PHP version must be exact major.minor.patch (no guesses or prereleases)")
	}
	var v [3]int
	for i := 0; i < 3; i++ {
		n, e := strconv.Atoi(m[i+1])
		if e != nil {
			return v, e
		}
		v[i] = n
	}
	return v, nil
}
func compare(a, b [3]int) int {
	for i := 0; i < 3; i++ {
		if a[i] < b[i] {
			return -1
		}
		if a[i] > b[i] {
			return 1
		}
	}
	return 0
}
func Load(path string) (Database, error) {
	b, e := os.ReadFile(path)
	if e != nil {
		return Database{}, e
	}
	var db Database
	if e = json.Unmarshal(b, &db); e != nil {
		return db, e
	}
	if db.SchemaVersion != 1 {
		return db, errors.New("unsupported advisory schema_version")
	}
	if _, e = time.Parse("2006-01-02", db.UpdatedAt); e != nil {
		return db, fmt.Errorf("invalid updated_at: %w", e)
	}
	if len(db.Advisories) == 0 {
		return db, errors.New("empty advisory database")
	}
	ids := map[string]bool{}
	for _, a := range db.Advisories {
		if !cveRE.MatchString(a.ID) || ids[a.ID] || a.Title == "" || a.Category == "" || a.Summary == "" || a.Remediation == "" || len(a.References) == 0 || len(a.Prerequisites) == 0 || len(a.FixedVersions) == 0 {
			return db, fmt.Errorf("invalid or duplicate advisory %q", a.ID)
		}
		ids[a.ID] = true
		if a.Severity != "critical" && a.Severity != "high" && a.Severity != "medium" && a.Severity != "low" {
			return db, fmt.Errorf("invalid severity for %s", a.ID)
		}
		seen := map[string]bool{}
		for _, branch := range a.SupportedBranches {
			if seen[branch] {
				return db, fmt.Errorf("duplicate branch in %s", a.ID)
			}
			seen[branch] = true
			fixed, ok := a.FixedVersions[branch]
			if !ok {
				return db, fmt.Errorf("missing fixed release for %s branch %s", a.ID, branch)
			}
			v, e := ParseVersion(fixed)
			if e != nil || fmt.Sprintf("%d.%d", v[0], v[1]) != branch {
				return db, fmt.Errorf("invalid fixed release for %s branch %s", a.ID, branch)
			}
		}
		if len(seen) != len(a.FixedVersions) {
			return db, fmt.Errorf("inconsistent fixed branches for %s", a.ID)
		}
		if a.CWE != "" && !cweIDRE.MatchString(a.CWE) {
			return db, fmt.Errorf("invalid CWE identifier for %s", a.ID)
		}
		for _, ref := range a.References {
			if !strings.HasPrefix(ref, "https://") {
				return db, fmt.Errorf("non-HTTPS advisory reference for %s", a.ID)
			}
		}
	}
	if e = validateDiscovered(db); e != nil {
		return db, e
	}
	sort.Slice(db.Advisories, func(i, j int) bool { return db.Advisories[i].ID < db.Advisories[j].ID })
	return db, nil
}

// Evaluate is a conservative, offline applicability check. A version mismatch is
// never proof of vulnerability/exploitability, and backports must be checked.
func Evaluate(db Database, version, source string) []Assessment {
	results := make([]Assessment, 0, len(db.Advisories))
	observed, err := ParseVersion(version)
	for _, a := range db.Advisories {
		cvss := a.CVSS
		if cvss == nil {
			if published, ok := db.PublishedCVSS[a.ID]; ok {
				cvss = &published
			}
		}
		r := Assessment{CVSS: cvss, ID: a.ID, Title: a.Title, Category: a.Category, Severity: a.Severity, VersionSource: source, VersionStatus: "unknown", ExposureStatus: "not_assessed", Confidence: "low", References: append([]string(nil), a.References...), Remediation: a.Remediation, CWE: a.CWE, OWASP: a.OWASP}
		if err != nil {
			r.Reason = "Exact PHP patch version not observed; applicability cannot be established"
		} else {
			r.Version = fmt.Sprintf("%d.%d.%d", observed[0], observed[1], observed[2])
			branch := fmt.Sprintf("%d.%d", observed[0], observed[1])
			if fixed, ok := a.FixedVersions[branch]; ok {
				fixedV, _ := ParseVersion(fixed)
				if compare(observed, fixedV) < 0 {
					r.VersionStatus = "upstream_affected_range"
					r.ExposureStatus = "potential"
					r.Confidence = "medium"
					r.Reason = "Observed version predates upstream fixed release " + fixed + "; vendor backports and exploitation prerequisites are unverified"
					r.ConditionsUnverified = append([]string{"Whether the deployment includes a vendor-backported patch"}, a.Prerequisites...)
				} else {
					r.VersionStatus = "upstream_fixed_range"
					r.ExposureStatus = "not_demonstrated"
					r.Confidence = "medium"
					r.Reason = "Observed version is at or above upstream fix " + fixed + "; deployment integrity and other weaknesses are not assessed"
				}
			} else {
				r.Reason = "No defined upstream fixed-version rule for PHP branch " + branch + "; vendor and EOL status require separate investigation"
			}
		}
		results = append(results, r)
	}
	for _, a := range db.Discovered {
		if isRejectedStatus(a.Status) {
			continue
		}
		cvss := a.CVSS
		if cvss == nil {
			if published, ok := db.PublishedCVSS[a.ID]; ok {
				cvss = &published
			}
		}
		status, exposure, confidence, reason := evaluateDiscovered(a, observed, err)
		res := Assessment{CVSS: cvss, ID: a.ID, Title: a.Summary, Category: "php_advisory_review", Severity: "unrated", Version: version, VersionSource: source, VersionStatus: status, ExposureStatus: exposure, Confidence: confidence, Reason: reason, References: []string{"https://nvd.nist.gov/vuln/detail/" + a.ID}, Remediation: "Review vendor advisory and affected releases; apply verified applicable fixes."}
		if classes := R2SignalClasses(a.Summary); len(classes) > 0 {
			// Tag with the R2 php2shell-style condition classes; Category stays
			// php_advisory_review so discovered records remain distinguishable.
			res.R2Signals = classes
			res.Reason += "; R2 condition classes from description: " + strings.Join(classes, ", ")
		}
		if status == "upstream_affected_range" {
			res.ConditionsUnverified = []string{"Whether the deployment includes a vendor-backported patch", "Whether the vulnerable code path is reachable on this deployment"}
		}
		results = append(results, res)
	}
	return results
}
