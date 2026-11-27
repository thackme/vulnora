// v09947: offline two-track acceptance evidence. It does not run target HTTP requests.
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
	"sort"
	"strings"

	"github.com/YOUR_USERNAME/php-assessment/internal/advisory"
	"github.com/YOUR_USERNAME/php-assessment/internal/workflow"
)

type version struct {
	Runtime  string `json:"runtime"`
	PHP      string `json:"php_version"`
	Source   string `json:"source"`
	Evidence string `json:"evidence_ref"`
}
type versions struct {
	Schema   int       `json:"schema_version"`
	Versions []version `json:"versions"`
}
type chainStep struct {
	ID       string `json:"id"`
	Requires string `json:"requires,omitempty"`
	Provides string `json:"provides,omitempty"`
	Outcome  string `json:"outcome"`
	Requests int    `json:"requests"`
}
type chainInput struct {
	Schema        int         `json:"schema_version"`
	Authorized    bool        `json:"authorized_local_lab"`
	RequestBudget int         `json:"request_budget"`
	Steps         []chainStep `json:"steps"`
}
type sourceHash struct {
	File   string `json:"file"`
	SHA256 string `json:"sha256"`
}
type finding struct {
	Advisory       string `json:"advisory"`
	Runtime        string `json:"runtime"`
	PHP            string `json:"php_version"`
	Classification string `json:"classification"`
	Provenance     string `json:"provenance"`
	Reference      string `json:"reference"`
	Limitation     string `json:"limitation"`
}
type stepResult struct {
	ID       string `json:"id"`
	Status   string `json:"status"`
	Reason   string `json:"reason"`
	Requests int    `json:"requests"`
}
type output struct {
	Schema           int          `json:"schema_version"`
	Decision         string       `json:"decision"`
	InputHashes      []sourceHash `json:"input_hashes"`
	AdvisoryFindings []finding    `json:"advisory_findings"`
	ChainSteps       []stepResult `json:"chain_steps"`
	RequestsUsed     int          `json:"requests_used"`
	Pending          []string     `json:"pending"`
}

type bulletin struct {
	ID     string
	Branch string
	Floor  [3]int
	Fix    [3]int
	URL    string
}

var bulletins = []bulletin{
	{"GHSA-g3vh-838c-65v7", "8.3", [3]int{8, 3, 0}, [3]int{8, 3, 37}, "https://github.com/php/php-src/security/advisories/GHSA-g3vh-838c-65v7"},
	{"GHSA-g3vh-838c-65v7", "8.4", [3]int{8, 4, 0}, [3]int{8, 4, 28}, "https://github.com/php/php-src/security/advisories/GHSA-g3vh-838c-65v7"},
	{"GHSA-g3vh-838c-65v7", "8.5", [3]int{8, 5, 0}, [3]int{8, 5, 13}, "https://github.com/php/php-src/security/advisories/GHSA-g3vh-838c-65v7"},
	{"GHSA-2fjv-p558-g82m", "8.5", [3]int{8, 5, 0}, [3]int{8, 5, 13}, "https://github.com/php/php-src/security/advisories/GHSA-2fjv-p558-g82m"},
}

func decode[T any](path string) (T, []byte, error) {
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
	var extra any
	if e = d.Decode(&extra); !errors.Is(e, io.EOF) {
		if e == nil {
			return v, nil, errors.New("multiple JSON objects")
		}
		return v, nil, e
	}
	return v, b, nil
}
func digest(path string, raw []byte) sourceHash {
	h := sha256.Sum256(raw)
	return sourceHash{filepath.Base(path), hex.EncodeToString(h[:])}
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
func checkVersions(v versions) ([]finding, error) {
	if v.Schema != 1 {
		return nil, errors.New("unsupported versions schema")
	}
	seen := map[string]bool{}
	list := []finding{}
	for _, x := range v.Versions {
		if seen[x.Runtime] || (x.Runtime != "cgi" && x.Runtime != "fpm" && x.Runtime != "cli") || strings.TrimSpace(x.Source) == "" || strings.TrimSpace(x.Evidence) == "" {
			return nil, fmt.Errorf("invalid runtime evidence: %q", x.Runtime)
		}
		seen[x.Runtime] = true
		pv, e := advisory.ParseVersion(x.PHP)
		if e != nil {
			return nil, e
		}
		for _, b := range bulletins {
			if fmt.Sprintf("%d.%d", pv[0], pv[1]) != b.Branch {
				continue
			}
			cls := "upstream_fixed_range"
			if compare(pv, b.Floor) >= 0 && compare(pv, b.Fix) < 0 {
				cls = "upstream_affected_range"
			}
			list = append(list, finding{b.ID, x.Runtime, x.PHP, cls, x.Source + ": " + x.Evidence, b.URL, "Version range does not establish deployed package patch provenance, reachable prerequisites, or exploitability"})
		}
	}
	if len(seen) != 3 {
		return nil, errors.New("all three runtimes require observed versions")
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Advisory == list[j].Advisory {
			return list[i].Runtime < list[j].Runtime
		}
		return list[i].Advisory < list[j].Advisory
	})
	return list, nil
}
func reviewChain(in chainInput) ([]stepResult, int, error) {
	if in.Schema != 1 || !in.Authorized || in.RequestBudget < 0 || in.RequestBudget > 64 || len(in.Steps) < 2 || len(in.Steps) > 32 {
		return nil, 0, errors.New("chain requires bounded authorized local-lab plan")
	}
	defs := []workflow.Definition{}
	byID := map[string]chainStep{}
	usedCaps := map[string]bool{}
	for _, s := range in.Steps {
		if s.ID == "" || byID[s.ID].ID != "" || s.Requests < 0 || s.Requests > 16 || (s.Outcome != "observed" && s.Outcome != "not_observed" && s.Outcome != "failed") {
			return nil, 0, fmt.Errorf("invalid chain step %q", s.ID)
		}
		if s.Provides != "" {
			if usedCaps[s.Provides] {
				return nil, 0, errors.New("duplicate capability")
			}
			usedCaps[s.Provides] = true
		}
		byID[s.ID] = s
		defs = append(defs, workflow.Definition{ID: s.ID, Requires: s.Requires, Provides: s.Provides})
	}
	for _, s := range in.Steps {
		if s.Requires != "" && !usedCaps[s.Requires] {
			return nil, 0, fmt.Errorf("unresolved capability %q", s.Requires)
		}
	}
	ordered, e := workflow.OrderDependencies(defs)
	if e != nil {
		return nil, 0, e
	}
	observed := map[string]bool{}
	results := []stepResult{}
	requests := 0
	for _, d := range ordered {
		s := byID[d.ID]
		r := stepResult{ID: s.ID, Requests: 0}
		if s.Requires != "" && !observed[s.Requires] {
			r.Status = "skipped_dependency"
			r.Reason = "required capability was not observed"
		} else if requests+s.Requests > in.RequestBudget {
			r.Status = "blocked_budget"
			r.Reason = "request budget exhausted"
		} else {
			requests += s.Requests
			r.Requests = s.Requests
			r.Status = s.Outcome
			r.Reason = "operator-attested replay only; not live execution"
			if s.Outcome == "observed" && s.Provides != "" {
				observed[s.Provides] = true
			}
		}
		results = append(results, r)
	}
	return results, requests, nil
}
func run(versionsPath, chainPath string) (output, error) {
	out := output{Schema: 1, Decision: "review_required", Pending: []string{"Confirm effective vendor/distro patch provenance and vulnerability prerequisites; these are upstream version comparisons only", "Validate actual authorized multi-step execution against the workflow engine and security budgets", "Independent review and v1 scope acceptance remain outstanding"}}
	v, vb, e := decode[versions](versionsPath)
	if e != nil {
		return out, e
	}
	c, cb, e := decode[chainInput](chainPath)
	if e != nil {
		return out, e
	}
	out.AdvisoryFindings, e = checkVersions(v)
	if e != nil {
		return out, e
	}
	out.ChainSteps, out.RequestsUsed, e = reviewChain(c)
	if e != nil {
		return out, e
	}
	out.InputHashes = []sourceHash{digest(versionsPath, vb), digest(chainPath, cb)}
	return out, nil
}
func main() {
	v := flag.String("versions", "release/r2-runtime-versions.json", "observed versions JSON")
	c := flag.String("chain", "release/v09947-chain-example.json", "authorized lab outcome replay JSON")
	o := flag.String("output", "v09947-dual-report.json", "output path")
	flag.Parse()
	result, e := run(*v, *c)
	if e != nil {
		fmt.Fprintln(os.Stderr, "v0.99.47 rejected:", e)
		os.Exit(1)
	}
	b, e := json.MarshalIndent(result, "", "  ")
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	if e = os.WriteFile(*o, append(b, '\n'), 0600); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	fmt.Printf("v0.99.47 dual review: %s (%d advisory records; %d chain steps, %d budgeted requests); %s\n", result.Decision, len(result.AdvisoryFindings), len(result.ChainSteps), result.RequestsUsed, *o)
}
