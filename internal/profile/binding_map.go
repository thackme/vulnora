package profile

// Offline binding portability: suggest discovered inputs, but require a human
// to explicitly select each binding before generating a new assessment profile.
// No HTTP requests, active tests, or vulnerability claims are made here.
import (
	"encoding/json"
	"errors"
	"fmt"
	"github.com/YOUR_USERNAME/php-assessment/internal/jsoninput"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/YOUR_USERNAME/php-assessment/internal/scanner"
)

type BindingCandidate struct {
	Endpoint                    string   `json:"endpoint"`
	Method                      string   `json:"method"`
	Parameter                   string   `json:"parameter"`
	Evidence                    []string `json:"evidence"`
	ParameterNameMatchesProfile bool     `json:"parameter_name_matches_profile"`
	ExecutionSupported          bool     `json:"execution_supported"`
	RequiresStateReview         bool     `json:"requires_state_review,omitempty"`
	StateHints                  []string `json:"state_hints,omitempty"`
}
type BindingOption struct {
	WorkflowID        string             `json:"workflow_id"`
	Category          string             `json:"category,omitempty"`
	ExistingPath      string             `json:"existing_path,omitempty"`
	ExistingParameter string             `json:"existing_parameter,omitempty"`
	Status            string             `json:"status"`
	Candidates        []BindingCandidate `json:"candidates"`
}
type BindingMap struct {
	ProfileID string          `json:"profile_id"`
	Target    string          `json:"target"`
	Options   []BindingOption `json:"options"`
	Note      string          `json:"note"`
}
type BindingSelection struct {
	WorkflowID string `json:"workflow_id"`
	Endpoint   string `json:"endpoint"`
	Parameter  string `json:"parameter"`
	Method     string `json:"method,omitempty"`
}

func canonicalBindingEndpoint(raw, target string) (string, error) {
	root, err := url.Parse(target)
	if err != nil || root.Host == "" {
		return "", errors.New("invalid report target")
	}
	u, err := url.Parse(raw)
	if err != nil || u == nil || u.Scheme != root.Scheme || !strings.EqualFold(u.Host, root.Host) || u.User != nil || u.Fragment != "" || u.Opaque != "" {
		return "", errors.New("endpoint outside approved target origin")
	}
	if u.RawPath != "" {
		return "", errors.New("encoded endpoint paths require manual review")
	}
	path := u.EscapedPath()
	prefix := root.EscapedPath()
	if prefix == "" {
		prefix = "/"
	}
	if !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}
	if !(path == strings.TrimSuffix(prefix, "/") || strings.HasPrefix(path, prefix)) {
		return "", errors.New("endpoint outside approved path scope")
	}
	if strings.Contains(u.Path, "..") || strings.Contains(u.Path, "\\") || strings.Contains(u.Path, "//") {
		return "", errors.New("unsupported endpoint path")
	}
	u.RawQuery = ""
	u.ForceQuery = false
	return u.String(), nil
}

func (p Loaded) DiscoverBindingMap(report scanner.Report) (BindingMap, error) {
	output := BindingMap{ProfileID: p.Manifest.ID, Target: report.Target, Note: "Discovery hints are not proof of parameter behavior or vulnerability. Explicit selection is required; GET bindings can be selected for existing GET-only workflows; POST forms are discovery-only and require separate method-aware executor support."}
	if report.Status != "completed" || report.Target == "" {
		return output, errors.New("binding map requires a completed discovery report")
	}
	if err := p.ValidateTarget(report.Target, true); err != nil {
		return output, err
	}
	type candidate struct {
		endpoint, parameter, method string
		stateHints                  map[string]bool
		evidence                    map[string]bool
	}
	discovered := map[string]*candidate{}
	add := func(raw, name, method, source string, hints ...string) {
		if len(discovered) >= 256 {
			return
		}
		if !validParameterName(name) {
			return
		}
		endpoint, err := canonicalBindingEndpoint(raw, report.Target)
		if err != nil {
			return
		}
		key := method + "\x00" + endpoint + "\x00" + name
		if discovered[key] == nil {
			discovered[key] = &candidate{endpoint: endpoint, parameter: name, method: method, evidence: map[string]bool{}, stateHints: map[string]bool{}}
		}
		discovered[key].evidence[source] = true
		for _, hint := range hints {
			discovered[key].stateHints[hint] = true
		}
	}
	for _, e := range report.Endpoints {
		for _, name := range e.Parameters {
			add(e.URL, name, "GET", "query")
		}
	}
	for _, f := range report.Forms {
		method := strings.ToUpper(strings.TrimSpace(f.Method))
		if method == "" {
			method = "GET"
		}
		if method != "GET" && method != "POST" {
			continue
		}
		hasToken := false
		for _, field := range f.Fields {
			if isStateTokenName(field) {
				hasToken = true
			}
		}
		for _, name := range f.Fields {
			hints := []string{}
			if method == "POST" {
				hints = append(hints, "post_submission_requires_explicit_approval")
			}
			if hasToken {
				hints = append(hints, "possible_csrf_or_state_token")
			}
			if isStateTokenName(name) {
				hints = append(hints, "possible_state_token_field")
			}
			source := "get_form"
			if method == "POST" {
				source = "post_form"
			}
			add(f.Action, name, method, source, hints...)
		}
	}
	for _, check := range p.Manifest.Checks {
		o := BindingOption{WorkflowID: check.WorkflowID, Status: "no_discovered_inputs", Candidates: []BindingCandidate{}}
		if check.Discovery != nil {
			o.Category = check.Discovery.Category
			o.ExistingPath = check.Discovery.PathSuffix
			o.ExistingParameter = check.Discovery.Parameter
		}
		for _, c := range discovered {
			sources := make([]string, 0, len(c.evidence))
			for s := range c.evidence {
				sources = append(sources, s)
			}
			sort.Strings(sources)
			hints := make([]string, 0, len(c.stateHints))
			for hint := range c.stateHints {
				hints = append(hints, hint)
			}
			sort.Strings(hints)
			o.Candidates = append(o.Candidates, BindingCandidate{Endpoint: c.endpoint, Method: c.method, Parameter: c.parameter, Evidence: sources, ParameterNameMatchesProfile: c.parameter == o.ExistingParameter, ExecutionSupported: c.method == "GET", RequiresStateReview: len(hints) > 0, StateHints: hints})
		}
		sort.Slice(o.Candidates, func(i, j int) bool {
			a, b := o.Candidates[i], o.Candidates[j]
			if a.ParameterNameMatchesProfile != b.ParameterNameMatchesProfile {
				return a.ParameterNameMatchesProfile
			}
			if a.ExecutionSupported != b.ExecutionSupported {
				return a.ExecutionSupported
			}
			if a.Endpoint != b.Endpoint {
				return a.Endpoint < b.Endpoint
			}
			return a.Parameter < b.Parameter
		})
		for _, c := range o.Candidates {
			if c.ExecutionSupported {
				o.Status = "manual_selection_required"
				break
			}
		}
		if o.Status == "no_discovered_inputs" && len(o.Candidates) > 0 {
			o.Status = "unsupported_post_only"
		}
		output.Options = append(output.Options, o)
	}
	return output, nil
}

func validParameterName(s string) bool {
	if len(s) < 1 || len(s) > 64 || !(s[0] >= 'A' && s[0] <= 'Z' || s[0] >= 'a' && s[0] <= 'z') {
		return false
	}
	for _, c := range s {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_') {
			return false
		}
	}
	return true
}

// ApplyBindingSelections requires one explicit, unique discovered GET input per
// workflow, including all checks. The result is a profile file, never a scan.
// The caller is responsible for writing it and reloading via Load.
func (p Loaded) ApplyBindingSelections(report scanner.Report, selections []BindingSelection, originalProfile, destination string) (Manifest, error) {
	bm, err := p.DiscoverBindingMap(report)
	if err != nil {
		return Manifest{}, err
	}
	if len(selections) != len(bm.Options) {
		return Manifest{}, fmt.Errorf("expected exactly %d explicit workflow selections", len(bm.Options))
	}
	provided := map[string]BindingSelection{}
	for _, s := range selections {
		if _, ok := provided[s.WorkflowID]; ok {
			return Manifest{}, fmt.Errorf("duplicate selection for %q", s.WorkflowID)
		}
		provided[s.WorkflowID] = s
	}
	revised := p.Manifest
	revised.Checks = append([]Check(nil), p.Manifest.Checks...)
	used := map[string]bool{}
	for i, o := range bm.Options {
		s, ok := provided[o.WorkflowID]
		if !ok {
			return Manifest{}, fmt.Errorf("missing selection for %q", o.WorkflowID)
		}
		endpoint, err := canonicalBindingEndpoint(s.Endpoint, report.Target)
		if err != nil {
			return Manifest{}, fmt.Errorf("%s: %w", o.WorkflowID, err)
		}
		if s.Endpoint != endpoint {
			return Manifest{}, fmt.Errorf("%s: selection endpoint must be canonical without query", o.WorkflowID)
		}
		matched := false
		for _, c := range o.Candidates {
			if c.Endpoint == endpoint && c.Parameter == s.Parameter && c.Method == "GET" && (s.Method == "" || strings.EqualFold(s.Method, "GET")) {
				matched = true
				break
			}
		}
		if !matched {
			return Manifest{}, fmt.Errorf("%s: selected GET endpoint and parameter were not discovered together or method is unsupported for this workflow", o.WorkflowID)
		}
		key := endpoint + "\x00" + s.Parameter
		if used[key] {
			return Manifest{}, fmt.Errorf("the same discovered input cannot be assigned to multiple workflows")
		}
		used[key] = true
		if revised.Checks[i].Discovery == nil {
			return Manifest{}, fmt.Errorf("%s has no discovery binding", o.WorkflowID)
		}
		d := *revised.Checks[i].Discovery
		u, _ := url.Parse(endpoint)
		d.PathSuffix = u.Path
		d.Parameter = s.Parameter
		d.Confidence = "low"
		d.Reason = "Manually selected from recorded GET discovery; applicability and vulnerability are not established"
		revised.Checks[i].Discovery = &d
		sourceDir := filepath.Join(filepath.Dir(originalProfile), revised.Checks[i].Directory)
		sourceDir, err = filepath.Abs(sourceDir)
		if err != nil {
			return Manifest{}, err
		}
		destDir, err := filepath.Abs(filepath.Dir(destination))
		if err != nil {
			return Manifest{}, err
		}
		relative, err := filepath.Rel(destDir, sourceDir)
		if err != nil {
			return Manifest{}, err
		}
		revised.Checks[i].Directory = filepath.ToSlash(relative)
	}
	if revised.ID == "" {
		return Manifest{}, errors.New("profile identifier missing")
	}
	revised.ID += "-rebound"
	revised.Name += " (manually rebound)"
	revised.Description = "Manually selected GET bindings from a prior authorized discovery report. Runtime semantics, SQL controls and exploitability must be verified separately."
	// All returned bindings still require active approval; no change is made
	// to allowed_hosts, verification controls, or workflow operation definitions.
	return revised, nil
}

func SaveReboundProfile(path string, manifest Manifest) error {
	data, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0600)
}

func isStateTokenName(name string) bool {
	s := strings.ToLower(name)
	return strings.Contains(s, "csrf") || strings.Contains(s, "nonce") || s == "_token" || s == "authenticity_token" || s == "user_token" || s == "__requestverificationtoken"
}

// ReadBindingSelections accepts BOM-prefixed UTF-8 JSON without accepting
// non-JSON input or rewriting user files.
func ReadBindingSelections(path string) ([]BindingSelection, error) {
	var selections []BindingSelection
	if err := jsoninput.Read(path, &selections); err != nil {
		return nil, err
	}
	return selections, nil
}
