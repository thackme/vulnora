// v09948full reconciles existing historical evidence and deployment attestations.// It is offline and never sends a network request.
package main

import (
	"crypto/sha256"

	"encoding/hex"

	"encoding/json"

	"errors"

	"flag"

	"fmt"

	"os"

	"path/filepath"

	"sort"

	"strings"
)

type Source struct {
	File string `json:"file"`

	SHA256 string `json:"sha256"`
}

type Item struct {
	VulnerabilityID string `json:"vulnerability_id"`

	Category string `json:"category"`

	SourceFile string `json:"source_file"`

	SourceFiles []string `json:"source_files"`
}

type Compat struct {
	Source string `json:"source"`

	Target string `json:"target"`

	Status string `json:"status"`
}

type Consolidated struct {
	Sources []Source `json:"sources"`

	Confirmed []Item `json:"confirmed_findings"`

	Potential []Item `json:"potential_findings"`

	Negative []Item `json:"negative_controls"`

	Observations []Item `json:"observations"`

	Compatibility []Compat `json:"application_compatibility_review"`
}

type Scope struct {
	Entries []struct {
		ID string `json:"id"`

		Status string `json:"status"`
	} `json:"entries"`
}

type Deployment struct {
	ID string `json:"id"`

	Runtime string `json:"runtime"`

	Target string `json:"target"`

	Authorized bool `json:"authorized"`

	Executed bool `json:"executed"`

	EvidenceFile string `json:"evidence_file"`

	EvidenceSHA256 string `json:"evidence_sha256"`

	CheckIDs []string `json:"check_ids"`

	Reviewer string `json:"reviewer"`
}

type Manifest struct {
	SchemaVersion int `json:"schema_version"`

	Deployments []Deployment `json:"deployments"`
}

type Area struct {
	ID string `json:"id"`

	Name string `json:"name"`

	Evidence []string `json:"historical_sources"`

	Confirmed int `json:"confirmed"`

	Potential int `json:"potential"`

	Negative int `json:"negative_controls"`

	Observations int `json:"observations"`

	HistoricalStatus string `json:"historical_status"`

	LiveEvidence []LiveEvidence `json:"live_evidence,omitempty"`

	Acceptance string `json:"acceptance"`

	Gaps []string `json:"gaps"`
}

type DeploymentResult struct {
	ID string `json:"id"`

	Runtime string `json:"runtime"`

	Target string `json:"target"`

	EvidenceSHA256 string `json:"evidence_sha256"`

	CheckIDs []string `json:"check_ids"`

	Status string `json:"status"`

	Reason string `json:"reason"`
}

type Report struct {
	SchemaVersion int `json:"schema_version"`

	Decision string `json:"decision"`

	Inputs map[string]string `json:"input_sha256"`

	Areas []Area `json:"areas"`

	Deployments []DeploymentResult `json:"deployments"`

	HistoricalSourcesVerified int `json:"historical_sources_verified"`

	CompatibilityMetadataEntries int `json:"compatibility_metadata_entries"`

	Pending []string `json:"pending"`

	Limitations []string `json:"limitations"`

	LiveEvidenceVerified int `json:"live_evidence_verified"`
}

var labels = map[string]string{"R1": "File inclusion", "R2": "Memory/stale-state/CGI", "R3": "File upload", "R4": "Deserialization", "R5": "Command injection", "R6": "SQL injection", "R7": "Path traversal", "R8": "Authentication/session", "R9": "Configuration exposure"}

func category(it Item) string {

	id := strings.ToLower(it.VulnerabilityID)

	c := strings.ToLower(it.Category)

	switch {

	case strings.Contains(id, "file_path_control") || strings.Contains(c, "file inclusion"):

		return "R1"

	case strings.Contains(id, "public_upload") || strings.Contains(c, "upload") && !strings.Contains(c, "progress"):

		return "R3"

	case strings.Contains(id, "deserial") || strings.Contains(c, "deserial"):

		return "R4"

	case strings.Contains(id, "command_injection") || strings.Contains(c, "command injection"):

		return "R5"

	case strings.Contains(c, "sql injection"):

		return "R6"

	case strings.Contains(c, "path traversal"):

		return "R7"

	case strings.Contains(id, "session") || strings.Contains(c, "session") || strings.Contains(c, "authentication") || strings.Contains(id, "loose_comparison_bypass"):

		return "R8"

	case strings.Contains(id, "configuration_exposure") || strings.Contains(id, "technology_disclosure") || strings.Contains(c, "phpinfo") || strings.Contains(c, "technology disclosure") || strings.Contains(c, "configuration exposure") || strings.Contains(c, "runtime disclosure"):

		return "R9"

	case strings.Contains(c, "cgi argument") || strings.Contains(c, "stale state") || strings.Contains(c, "memory corruption"):

		return "R2"

	}

	return ""

}

func load(path string, out any) (string, error) {

	b, e := os.ReadFile(path)

	if e != nil {

		return "", e

	}

	if e = json.Unmarshal(b, out); e != nil {

		return "", fmt.Errorf("%s: %w", path, e)

	}

	h := sha256.Sum256(b)

	return hex.EncodeToString(h[:]), nil

}

func checkEvidence(root, filename, hash string) error {

	if filename == "" || filepath.IsAbs(filename) || strings.Contains(filename, "\\\\") || strings.Contains(filename, "/") || filename == "." || filename == ".." {

		return errors.New("unsafe evidence path")

	}

	b, e := os.ReadFile(filepath.Join(root, filename))

	if e != nil {

		return e

	}

	h := sha256.Sum256(b)

	if !strings.EqualFold(hex.EncodeToString(h[:]), hash) {

		return fmt.Errorf("hash mismatch for %s", filename)

	}

	return nil

}

func attachLiveEvidence(

	areas map[string]*Area,

	live []LiveEvidence,

) (int, error) {
	// Validate the entire batch before attaching anything.
	for _, le := range live {

		switch le.EvidenceKind {

		case "workflow_outcome",

			"parameter_assessment",

			"finding",

			"advisory_assessment",
			"chain_control":

		default:

			return 0, fmt.Errorf(

				"unsupported live evidence kind %q",

				le.EvidenceKind,
			)

		}

		area, ok := areas[le.CheckID]

		if !ok || area == nil {

			return 0, fmt.Errorf(

				"unknown live evidence area %q",

				le.CheckID,
			)

		}

	}

	for _, le := range live {

		areas[le.CheckID].LiveEvidence = append(

			areas[le.CheckID].LiveEvidence,

			le,
		)

	}

	return len(live), nil

}

func run(root, reportPath, scopePath, manifestPath string) (Report, error) {

	r := Report{SchemaVersion: 1, Decision: "review_required", Inputs: map[string]string{}, Pending: []string{}, Limitations: []string{"Offline historical reconciliation only; source targets are not one common deployment.", "A reported negative control is not proof of general absence of vulnerability.", "Historical compatibility entries are metadata only; they do not demonstrate general real-world PHP compatibility.", "Live scanner reports are operator-provided evidence; validated hashes and recorded outcomes do not establish independent acceptance or cross-deployment coverage."}}

	var c Consolidated

	h, e := load(reportPath, &c)

	if e != nil {

		return r, e

	}

	r.Inputs["consolidated_report"] = h

	var s Scope

	h, e = load(scopePath, &s)

	if e != nil {

		return r, e

	}

	r.Inputs["scope_contract"] = h

	if len(c.Sources) == 0 || len(s.Entries) == 0 {

		return r, errors.New("empty historical evidence or scope")

	}

	seen := map[string]bool{}

	for _, src := range c.Sources {

		if seen[src.File] {

			return r, fmt.Errorf("duplicate source %s", src.File)

		}

		seen[src.File] = true

		if e = checkEvidence(root, src.File, src.SHA256); e != nil {

			return r, e

		}

		r.HistoricalSourcesVerified++

	}

	sm := map[string]string{}

	for _, ent := range s.Entries {

		sm[ent.ID] = ent.Status

	}

	areas := map[string]*Area{}

	sets := map[string]map[string]bool{}

	for i := 1; i <= 9; i++ {

		id := fmt.Sprintf("R%d", i)

		a := &Area{ID: id, Name: labels[id], Acceptance: "review_required", Gaps: []string{}}

		areas[id] = a

		sets[id] = map[string]bool{}

	}

	apply := func(items []Item, kind string) error {

		for _, v := range items {

			id := category(v)

			if id == "" {

				continue

			}

			a := areas[id]

			sources := append([]string{}, v.SourceFiles...)

			if len(sources) == 0 {

				sources = append(sources, v.SourceFile)

			}

			if len(sources) == 0 || sources[0] == "" {

				return fmt.Errorf("missing source for %s", v.Category)

			}

			for _, src := range sources {

				if !seen[src] {

					return fmt.Errorf("unknown historical source %s", src)

				}

				sets[id][src] = true

			}

			switch kind {

			case "confirmed":

				a.Confirmed++

			case "potential":

				a.Potential++

			case "negative":

				a.Negative++

			case "observed":

				a.Observations++

			}

		}

		return nil

	}

	if e = apply(c.Confirmed, "confirmed"); e != nil {

		return r, e

	}

	if e = apply(c.Potential, "potential"); e != nil {

		return r, e

	}

	if e = apply(c.Negative, "negative"); e != nil {

		return r, e

	}

	if e = apply(c.Observations, "observed"); e != nil {

		return r, e

	}

	for i := 1; i <= 9; i++ {

		id := fmt.Sprintf("R%d", i)

		a := areas[id]

		for src := range sets[id] {

			a.Evidence = append(a.Evidence, src)

		}

		sort.Strings(a.Evidence)

		if len(a.Evidence) == 0 {

			a.HistoricalStatus = "no_mapped_historical_evidence"

			a.Gaps = append(a.Gaps, "No matching consolidated evidence; review other category-specific reports")

		} else {

			a.HistoricalStatus = "historical_evidence_identified"

		}

		if a.Confirmed == 0 {

			a.Gaps = append(a.Gaps, "No mapped confirmed finding in historical consolidation (may be appropriate for non-confirmable remotely)")

		}

		if a.Negative == 0 {

			a.Gaps = append(a.Gaps, "No mapped negative control in historical consolidation")

		}

		if sm[id] != "accepted" {

			a.Gaps = append(a.Gaps, "v1 scope requirement not independently accepted")

		}

		if id == "R2" {

			a.Gaps = append(a.Gaps, "Native memory and advisory-specific CGI applicability not established by historical reports")

		}

		r.Areas = append(r.Areas, *a)

	}

	r.CompatibilityMetadataEntries = len(c.Compatibility)

	if manifestPath != "" {

		var m Manifest

		h, e = load(manifestPath, &m)

		if e != nil {

			return r, e

		}

		r.Inputs["deployment_manifest"] = h

		if m.SchemaVersion != 1 {

			return r, errors.New("unsupported deployment manifest schema")

		}

		dseen := map[string]bool{}

		for _, d := range m.Deployments {

			if d.ID == "" || dseen[d.ID] {

				return r, errors.New("duplicate or empty deployment id")

			}

			dseen[d.ID] = true

			v := DeploymentResult{ID: d.ID, Runtime: d.Runtime, Target: d.Target, CheckIDs: d.CheckIDs, Status: "review_required"}

			if !d.Authorized || !d.Executed || d.Reviewer == "" || len(d.CheckIDs) == 0 || d.Runtime == "" || d.Target == "" {

				v.Reason = "Missing authorization, execution, reviewer, checks, runtime or target"

			} else if e = checkEvidence(root, d.EvidenceFile, d.EvidenceSHA256); e != nil {

				v.Reason = e.Error()

			} else {

				live, liveErr := loadLiveBundle(root, d)

				if liveErr != nil {

					return r, fmt.Errorf("deployment %s: %w", d.ID, liveErr)

				}

				attached, attachErr := attachLiveEvidence(areas, live)
				if attachErr != nil {
					return r, fmt.Errorf("deployment %s: %w", d.ID, attachErr)
				}
				r.LiveEvidenceVerified += attached

				v.Status = "evidence_verified_requires_acceptance"

				v.Reason = "Bundle and referenced scanner report SHA-256 verified; substantive independent acceptance still required"

				v.EvidenceSHA256 = d.EvidenceSHA256

			}

			r.Deployments = append(r.Deployments, v)

		}

	}

	for i := range r.Areas {

		r.Areas[i].LiveEvidence = areas[r.Areas[i].ID].LiveEvidence

	}

	r.Pending = append(r.Pending, "Complete and independently approve R1–R9 positive/negative and configuration-specific acceptance criteria", "Perform authorized compatibility assessment on distinct real PHP deployments, including authentication and POST behavior where appropriate", "Resolve R2 native memory and CGI advisory prerequisites, severity reviews, and mentor approval")

	return r, nil

}

func main() {

	root := flag.String("root", ".", "repository root")

	consolidated := flag.String("report", "evidence-consolidated-v09936.json", "consolidated report")

	scope := flag.String("scope", "release/v1-scope.json", "scope contract")

	deploy := flag.String("deployments", "", "optional deployment attestation manifest")

	output := flag.String("output", "v09948-full-review.json", "JSON output")

	flag.Parse()

	r, e := run(*root, *consolidated, *scope, *deploy)

	if e != nil {

		fmt.Fprintln(os.Stderr, "v0.99.48 complete-scope audit rejected:", e)

		os.Exit(1)

	}

	b, e := json.MarshalIndent(r, "", "  ")

	if e != nil {

		panic(e)

	}

	if e = os.WriteFile(*output, append(b, '\n'), 0600); e != nil {

		panic(e)

	}

	fmt.Printf("v0.99.48 evidence reconciliation: %s (%d source hashes verified, %d R areas, %d compatibility metadata entries, %d deployment attestations); %s\n", r.Decision, r.HistoricalSourcesVerified, len(r.Areas), r.CompatibilityMetadataEntries, len(r.Deployments), *output)

}
