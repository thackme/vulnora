// Package profile loads explicitly declared local assessment groups.
// Profiles never infer or authorize active probes on their own.
package profile

import (
	"errors"
	"fmt"
	"github.com/YOUR_USERNAME/php-assessment/internal/jsoninput"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/YOUR_USERNAME/php-assessment/internal/scanner"
	"github.com/YOUR_USERNAME/php-assessment/internal/workflow"
)

type Discovery struct {
	PathSuffix string `json:"path_suffix,omitempty"`
	Parameter  string `json:"parameter,omitempty"`
	Category   string `json:"category,omitempty"`
	Confidence string `json:"confidence,omitempty"`
	Reason     string `json:"reason,omitempty"`
}
type PortableSQL struct {
	Reference   string `json:"reference"`
	Absent      string `json:"absent"`
	RowMarker   string `json:"row_marker"`
	NoRowMarker string `json:"no_row_marker"`
}
type Check struct {
	PortableSQL *PortableSQL `json:"portable_sql,omitempty"`
	Directory   string       `json:"directory"`
	WorkflowID  string       `json:"workflow_id"`
	Mode        string       `json:"mode"` // active or passive
	Discovery   *Discovery   `json:"discovery,omitempty"`
}
type Manifest struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Description  string   `json:"description"`
	AllowedHosts []string `json:"allowed_hosts"`
	Checks       []Check  `json:"checks"`
}
type Loaded struct {
	Manifest         Manifest
	Definitions      []workflow.Definition
	DiscoveryFilters map[string]scanner.DiscoveryFilter
}

func Load(path string) (Loaded, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Loaded{}, err
	}
	var m Manifest
	if err = jsoninput.Unmarshal(data, &m); err != nil {
		return Loaded{}, fmt.Errorf("profile JSON: %w", err)
	}
	if m.ID == "" || m.Name == "" || len(m.Checks) == 0 || len(m.AllowedHosts) == 0 {
		return Loaded{}, errors.New("profile requires id, name, allowed_hosts and checks")
	}
	if len(m.Checks) > 24 {
		return Loaded{}, errors.New("profile exceeds maximum of 24 checks")
	}
	for _, host := range m.AllowedHosts {
		if host != "127.0.0.1" && host != "localhost" && host != "[::1]" {
			return Loaded{}, fmt.Errorf("profile %q allows unsupported host %q; v0.40 profiles are restricted to loopback", m.ID, host)
		}
	}
	defs := make([]workflow.Definition, 0, len(m.Checks))
	seen := map[string]bool{}
	filters := map[string]scanner.DiscoveryFilter{}
	for _, c := range m.Checks {
		if c.Mode != "active" && c.Mode != "passive" {
			return Loaded{}, fmt.Errorf("workflow %q has invalid mode %q", c.WorkflowID, c.Mode)
		}
		if c.Directory == "" || c.WorkflowID == "" || filepath.IsAbs(c.Directory) {
			return Loaded{}, errors.New("profile check requires a relative directory and workflow_id")
		}
		folder := filepath.Clean(filepath.Join(filepath.Dir(path), c.Directory))
		all, err := workflow.Load(folder, workflow.DefaultRegistry())
		if err != nil {
			return Loaded{}, fmt.Errorf("profile workflow %q: %w", c.WorkflowID, err)
		}
		selected, err := scanner.SelectWorkflowIDs(all, []string{c.WorkflowID})
		if err != nil {
			return Loaded{}, fmt.Errorf("profile workflow directory %q: %w", folder, err)
		}
		if seen[c.WorkflowID] {
			return Loaded{}, fmt.Errorf("duplicate profile workflow ID %q", c.WorkflowID)
		}
		seen[c.WorkflowID] = true
		if c.PortableSQL != nil {
			if c.WorkflowID != "mapped-approved-sql-boolean" || c.Discovery == nil || c.Discovery.Category != "identifier_input" || c.Mode != "active" {
				return Loaded{}, fmt.Errorf("portable SQL requires the approved SQL verifier, active mode, and identifier discovery")
			}
			number := regexp.MustCompile(`^[0-9]{1,8}$`)
			marker := regexp.MustCompile(`^VULNORA_[A-Z0-9_]{3,72}$`)
			x := c.PortableSQL
			if !number.MatchString(x.Reference) || !number.MatchString(x.Absent) || x.Reference == x.Absent || !marker.MatchString(x.RowMarker) || !marker.MatchString(x.NoRowMarker) || x.RowMarker == x.NoRowMarker {
				return Loaded{}, fmt.Errorf("unsafe portable SQL controls for %q", c.WorkflowID)
			}
			for i := range selected[0].Steps {
				st := &selected[0].Steps[i]
				if st.Use == "http.parameter_replace" {
					switch st.SaveAs {
					case "reference_url":
						st.Value = x.Reference
					case "absent_url":
						st.Value = x.Absent
					case "truth_url":
						st.Value = x.Reference + " AND 1=1"
					case "falsity_url":
						st.Value = x.Reference + " AND 1=2"
					}
				}
				if st.Use == "verify.php_sql_boolean" {
					st.Value = x.RowMarker
					st.DenyMarker = x.NoRowMarker
				}
			}
		}
		if c.Discovery != nil {
			if selected[0].ForEach != "get_parameter" && selected[0].ForEach != "file_parameter" {
				return Loaded{}, fmt.Errorf("discovery criteria require for_each: get_parameter or file_parameter for workflow %q", c.WorkflowID)
			}
			if c.Discovery.Parameter == "" || !regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,63}$`).MatchString(c.Discovery.Parameter) || strings.Contains(c.Discovery.PathSuffix, "..") || strings.ContainsAny(c.Discovery.PathSuffix, "?#\\") || strings.Contains(c.Discovery.PathSuffix, "//") {
				return Loaded{}, fmt.Errorf("unsafe or empty discovery criteria for workflow %q", c.WorkflowID)
			}
			if c.Discovery.Category != "" || c.Discovery.Confidence != "" || c.Discovery.Reason != "" {
				if c.Discovery.Category != "reflection" && c.Discovery.Category != "file_path_input" && c.Discovery.Category != "identifier_input" {
					return Loaded{}, fmt.Errorf("unsupported mapping category for workflow %q", c.WorkflowID)
				}
				if c.Discovery.Confidence != "high" && c.Discovery.Confidence != "medium" && c.Discovery.Confidence != "low" {
					return Loaded{}, fmt.Errorf("invalid applicability confidence for workflow %q", c.WorkflowID)
				}
				if strings.TrimSpace(c.Discovery.Reason) == "" || len(c.Discovery.Reason) > 240 {
					return Loaded{}, fmt.Errorf("missing or excessive applicability reason for workflow %q", c.WorkflowID)
				}
				if c.Discovery.PathSuffix == "" {
					return Loaded{}, fmt.Errorf("mapped discovery requires an explicit path suffix for workflow %q", c.WorkflowID)
				}
			}
			if c.Discovery.Parameter != "" {
				// Mutate the local copy, never the shared workflow source on disk.
				for i := range selected[0].Steps {
					if selected[0].Steps[i].Use == "http.parameter_replace" && selected[0].Steps[i].Parameter != "@parameter" {
						selected[0].Steps[i].Parameter = c.Discovery.Parameter
					}
					if selected[0].Steps[i].Use == "verify.php_sql_boolean" {
						selected[0].Steps[i].Parameter = c.Discovery.Parameter
					}
				}
			}
			filters[c.WorkflowID] = scanner.DiscoveryFilter{PathSuffix: c.Discovery.PathSuffix, Parameter: c.Discovery.Parameter, Category: c.Discovery.Category, Confidence: c.Discovery.Confidence, Reason: c.Discovery.Reason}
		}
		defs = append(defs, selected[0])
	}
	ordered, err := workflow.OrderDependencies(defs)
	if err != nil {
		return Loaded{}, err
	}
	return Loaded{Manifest: m, Definitions: ordered, DiscoveryFilters: filters}, nil
}
func (p Loaded) ValidateTarget(raw string, active bool) error {
	u, err := url.Parse(raw)
	if err != nil || u == nil || u.Host == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return errors.New("invalid profile target")
	}
	host := strings.ToLower(u.Hostname())
	allowed := false
	for _, h := range p.Manifest.AllowedHosts {
		if strings.Trim(h, "[]") == host {
			allowed = true
		}
	}
	if !allowed {
		return fmt.Errorf("profile %q is not approved for target host %q", p.Manifest.ID, host)
	}
	if ip := net.ParseIP(host); ip != nil && !ip.IsLoopback() {
		return errors.New("profile target is not loopback")
	}
	for _, c := range p.Manifest.Checks {
		if c.Mode == "active" && !active {
			return fmt.Errorf("profile %q includes active checks: rerun with -active after reviewing 'vulnora plan -profile ...'", p.Manifest.ID)
		}
	}
	return nil
}
func (p Loaded) Coverage(r scanner.Report) []scanner.CoverageEntry {
	out := make([]scanner.CoverageEntry, 0, len(p.Manifest.Checks))
	for _, c := range p.Manifest.Checks {
		outcome := "no_match"
		reason := "workflow completed without a matching proof; this does not establish absence of vulnerability"
		for _, f := range r.Findings {
			for _, id := range f.DetectedBy {
				if id == c.WorkflowID {
					outcome = f.Status
					reason = "evidence-backed finding"
				}
			}
		}
		for _, f := range r.Observations {
			if f.RuleID == c.WorkflowID {
				outcome = f.Status
				reason = "diagnostic observation"
			}
		}
		for _, f := range r.ChainAssessments {
			if f.RuleID == c.WorkflowID {
				outcome = f.Status
				reason = f.Evidence
			}
		}
		// An attempted workflow with an execution failure must not be shown as
		// a clean negative. Distinguish inconclusive from genuine no_match.
		for _, p := range r.ParameterAssessments {
			if p.Workflow == c.WorkflowID && p.Outcome == "inconclusive" && outcome == "no_match" {
				outcome = "inconclusive"
				reason = "workflow execution failed; check scan errors and runtime prerequisites"
			}
		}
		for _, s := range r.SkippedWorkflows {
			if s.ID == c.WorkflowID {
				outcome = "not_assessed"
				if strings.HasPrefix(s.Reason, "not_applicable:") {
					outcome = "not_applicable"
				}
				reason = s.Reason
			}
		}
		entry := scanner.CoverageEntry{WorkflowID: c.WorkflowID, Mode: c.Mode, Outcome: outcome, Reason: reason}
		if c.Discovery != nil {
			entry.Category = c.Discovery.Category
			entry.ApplicabilityConfidence = c.Discovery.Confidence
			entry.ApplicabilityReason = c.Discovery.Reason
		}
		out = append(out, entry)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].WorkflowID < out[j].WorkflowID })
	return out
}

// ParameterCoverage retains the outcome of each actual input tested by a
// selected workflow. A missing proof is not a statement of application safety.
func (p Loaded) ParameterCoverage(r scanner.Report) []scanner.ParameterCoverageEntry {
	selected := map[string]bool{}
	for _, c := range p.Manifest.Checks {
		selected[c.WorkflowID] = true
	}
	out := make([]scanner.ParameterCoverageEntry, 0, len(r.ParameterAssessments))
	seen := map[string]int{}
	for _, item := range r.ParameterAssessments {
		if !selected[item.Workflow] {
			continue
		}
		outcome := item.Outcome
		switch outcome {
		case "not_observed":
			outcome = "no_match"
		case "skipped":
			outcome = "not_assessed"
		}
		entry := scanner.ParameterCoverageEntry{WorkflowID: item.Workflow, Method: item.Method, URL: item.URL, Parameter: item.Parameter, Outcome: outcome, Reason: item.Reason}
		// The same field can be discovered from both a form action and a URL
		// carrying a default query value. Both represent one assessment target.
		if parsed, err := url.Parse(entry.URL); err == nil && parsed.Host != "" {
			parsed.RawQuery = ""
			parsed.Fragment = ""
			entry.URL = parsed.String()
		}
		key := entry.WorkflowID + "|" + strings.ToUpper(entry.Method) + "|" + entry.URL + "|" + entry.Parameter
		if idx, ok := seen[key]; ok {
			// Preserve the most informative assessment in case duplicate
			// discovery records disagree. Never let a skipped record mask
			// a completed verification or an inconclusive test.
			if coverageRank(entry.Outcome) > coverageRank(out[idx].Outcome) {
				out[idx] = entry
			}
			continue
		}
		seen[key] = len(out)
		out = append(out, entry)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.WorkflowID != b.WorkflowID {
			return a.WorkflowID < b.WorkflowID
		}
		if a.URL != b.URL {
			return a.URL < b.URL
		}
		return a.Parameter < b.Parameter
	})
	return out
}

// coverageRank is used only to merge duplicate discovery records, never to
// interpret a no-match result as proof of safety.
func coverageRank(outcome string) int {
	switch outcome {
	case "confirmed", "verified":
		return 6
	case "inconclusive":
		return 5
	case "observed", "potential":
		return 4
	case "no_match":
		return 3
	case "not_assessed":
		return 2
	case "not_applicable":
		return 1
	default:
		return 0
	}
}

// BindingDiagnostics explains the status of each configured input mapping.
// It contains no submitted values, tokens, or response bodies.
func (p Loaded) BindingDiagnostics(r scanner.Report) []scanner.BindingDiagnostic {
	coverage := p.Coverage(r)
	byWorkflow := make(map[string]scanner.CoverageEntry, len(coverage))
	for _, c := range coverage {
		byWorkflow[c.WorkflowID] = c
	}
	out := make([]scanner.BindingDiagnostic, 0, len(p.Manifest.Checks))
	for _, check := range p.Manifest.Checks {
		if check.Discovery == nil {
			continue
		}
		c := byWorkflow[check.WorkflowID]
		reason := c.Reason
		if reason == "evidence-backed finding" {
			reason = "approved binding matched and verification evidence was recorded"
		}
		if reason == "workflow completed without a matching proof; this does not establish absence of vulnerability" {
			reason = "approved binding matched, but this verification did not establish the vulnerability"
		}
		out = append(out, scanner.BindingDiagnostic{
			WorkflowID: check.WorkflowID, PathSuffix: check.Discovery.PathSuffix,
			Parameter: check.Discovery.Parameter, Method: "GET", Outcome: c.Outcome,
			Reason: reason,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].WorkflowID < out[j].WorkflowID })
	return out
}
