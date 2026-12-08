package advisory

import (
	"fmt"
	"strings"
)

// VersionRange is one affected PHP interpreter range taken from an NVD CPE
// match (cpe:2.3:a:php:php). Empty bounds mean "unbounded". Exact holds a
// single affected version when NVD lists one directly in the CPE string.
type VersionRange struct {
	Exact          string `json:"exact,omitempty"`
	StartIncluding string `json:"start_including,omitempty"`
	StartExcluding string `json:"start_excluding,omitempty"`
	EndIncluding   string `json:"end_including,omitempty"`
	EndExcluding   string `json:"end_excluding,omitempty"`
}

type nvdConfiguration struct {
	Nodes []struct {
		CPEMatch []struct {
			Vulnerable            bool   `json:"vulnerable"`
			Criteria              string `json:"criteria"`
			VersionStartIncluding string `json:"versionStartIncluding"`
			VersionStartExcluding string `json:"versionStartExcluding"`
			VersionEndIncluding   string `json:"versionEndIncluding"`
			VersionEndExcluding   string `json:"versionEndExcluding"`
		} `json:"cpeMatch"`
	} `json:"nodes"`
}

// phpRanges extracts vulnerable php:php ranges. Bounds that are not plain
// x.y.z versions are dropped so a malformed record can never match.
func phpRanges(configs []nvdConfiguration) []VersionRange {
	var out []VersionRange
	seen := map[VersionRange]bool{}
	ok := func(v string) bool { _, err := ParseVersion(v); return v == "" || err == nil }
	for _, c := range configs {
		for _, n := range c.Nodes {
			for _, m := range n.CPEMatch {
				if !m.Vulnerable || !strings.HasPrefix(m.Criteria, "cpe:2.3:a:php:php:") {
					continue
				}
				r := VersionRange{StartIncluding: m.VersionStartIncluding, StartExcluding: m.VersionStartExcluding, EndIncluding: m.VersionEndIncluding, EndExcluding: m.VersionEndExcluding}
				if parts := strings.Split(m.Criteria, ":"); len(parts) > 5 && parts[5] != "*" && parts[5] != "-" {
					r.Exact = parts[5]
				}
				if r == (VersionRange{}) || !ok(r.Exact) || !ok(r.StartIncluding) || !ok(r.StartExcluding) || !ok(r.EndIncluding) || !ok(r.EndExcluding) {
					continue
				}
				if r.Exact == "" && r.EndIncluding == "" && r.EndExcluding == "" {
					continue // open-ended "all later versions" ranges are too broad to act on
				}
				if !seen[r] {
					seen[r] = true
					out = append(out, r)
				}
			}
		}
	}
	return out
}

func (r VersionRange) contains(v [3]int) bool {
	cmp := func(bound string) int { b, _ := ParseVersion(bound); return compare(v, b) }
	if r.Exact != "" {
		return cmp(r.Exact) == 0
	}
	if r.StartIncluding != "" && cmp(r.StartIncluding) < 0 {
		return false
	}
	if r.StartExcluding != "" && cmp(r.StartExcluding) <= 0 {
		return false
	}
	if r.EndIncluding != "" && cmp(r.EndIncluding) > 0 {
		return false
	}
	if r.EndExcluding != "" && cmp(r.EndExcluding) >= 0 {
		return false
	}
	return true
}

func (r VersionRange) String() string {
	if r.Exact != "" {
		return "= " + r.Exact
	}
	var parts []string
	if r.StartIncluding != "" {
		parts = append(parts, ">= "+r.StartIncluding)
	}
	if r.StartExcluding != "" {
		parts = append(parts, "> "+r.StartExcluding)
	}
	if r.EndIncluding != "" {
		parts = append(parts, "<= "+r.EndIncluding)
	}
	if r.EndExcluding != "" {
		parts = append(parts, "< "+r.EndExcluding)
	}
	return strings.Join(parts, ", ")
}

// evaluateDiscovered classifies a discovered (NVD-only) CVE against an
// observed version using its recorded ranges.
func evaluateDiscovered(a DiscoveredRecord, observed [3]int, versionErr error) (status, exposure, confidence, reason string) {
	if len(a.AffectedRanges) == 0 {
		return "unknown", "not_assessed", "low", "NVD discovery only; no machine-readable PHP version range recorded"
	}
	if versionErr != nil {
		return "unknown", "not_assessed", "low", "Exact PHP patch version not observed; NVD ranges cannot be applied"
	}
	for _, r := range a.AffectedRanges {
		if r.contains(observed) {
			return "upstream_affected_range", "potential", "medium", fmt.Sprintf("Observed version is inside NVD affected range (%s); vendor backports and exploitation prerequisites are unverified", r)
		}
	}
	return "outside_nvd_affected_range", "not_demonstrated", "medium", "Observed version is outside every NVD affected range recorded for this CVE"
}

// r2Signals are the generalized condition classes behind php2shell-style
// runtime chains. A newly published CVE whose NVD description matches one is
// grouped with the R2 runtime advisories automatically, without a code change.
var r2Signals = []struct{ class string; words []string }{
	{"memory handling", []string{"use-after-free", "use after free", "double free", "heap overflow", "heap-based buffer overflow", "out-of-memory", "out of memory", "memory corruption", "invalid memory", "uninitialized memory"}},
	{"stale or reused request state", []string{"stale", "request state", "reused state", "previous request", "worker shutdown", "request shutdown"}},
	{"multipart / session upload progress", []string{"multipart", "upload_progress", "upload progress", "rfc1867"}},
	{"CGI argument injection", []string{"php-cgi", "cgi mode", "argument injection", "command-line argument", "best-fit"}},
}

// R2SignalClasses returns the php2shell-style condition classes a CVE
// description indicates. Keyword matching is triage, not proof.
func R2SignalClasses(summary string) []string {
	s := strings.ToLower(summary)
	var out []string
	for _, sig := range r2Signals {
		for _, w := range sig.words {
			if strings.Contains(s, w) {
				out = append(out, sig.class)
				break
			}
		}
	}
	return out
}
