// r2review performs an offline, bounded PHP runtime/CGI prerequisite review.
// It does not execute requests, demonstrate exploitation, or assert memory safety.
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

type Observation struct {
	Key            string `json:"key"`
	Value          string `json:"value"`
	Source         string `json:"source"`
	EvidenceSHA256 string `json:"evidence_sha256"`
}
type Input struct {
	SchemaVersion int           `json:"schema_version"`
	Scope         string        `json:"scope"`
	Target        string        `json:"target"`
	Authorization string        `json:"authorization_reference"`
	Observations  []Observation `json:"observations"`
}
type Area struct {
	ID             string   `json:"id"`
	Classification string   `json:"classification"`
	Observed       []string `json:"observed,omitempty"`
	Missing        []string `json:"missing,omitempty"`
	Limitations    string   `json:"limitations"`
}
type Report struct {
	SchemaVersion int      `json:"schema_version"`
	Requirement   string   `json:"requirement"`
	Scope         string   `json:"scope"`
	Target        string   `json:"target"`
	InputSHA256   string   `json:"input_sha256"`
	Decision      string   `json:"decision"`
	Reviews       []Area   `json:"reviews"`
	Limitations   []string `json:"limitations"`
}

var allowed = map[string][]string{
	"php_sapi":                        {"cli-server", "apache2handler", "fpm-fcgi", "cgi-fcgi", "cli"},
	"cgi_handler_exposed":             {"yes", "no"},
	"cgi_argument_controls":           {"protected", "unprotected"},
	"cgi_force_redirect":              {"on", "off"},
	"session_upload_progress_enabled": {"on", "off"},
	"session_upload_progress_cleanup": {"on", "off"},
	"file_uploads":                    {"on", "off"},
	"worker_isolation_test":           {"passed", "failed", "not_assessed", "inconclusive"},
	"memory_safety_test":              {"passed", "failed", "not_assessed", "inconclusive"},
	"memory_limit":                    {"bounded", "unlimited"},
}

func contains(items []string, v string) bool {
	for _, x := range items {
		if x == v {
			return true
		}
	}
	return false
}
func safeFile(root, rel string) (string, error) {
	if rel == "" || filepath.IsAbs(rel) {
		return "", errors.New("source path must be relative and nonempty")
	}
	clean := filepath.Clean(rel)
	if clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", errors.New("source escapes evidence root")
	}
	base, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", err
	}
	full, err := filepath.EvalSymlinks(filepath.Join(base, clean))
	if err != nil {
		return "", err
	}
	relative, err := filepath.Rel(base, full)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return "", errors.New("source symlink escapes evidence root")
	}
	return full, nil
}
func validate(in Input, root string) (map[string]string, error) {
	if in.SchemaVersion != 1 || in.Scope != "authorized_deployment_review" || strings.TrimSpace(in.Target) == "" || strings.TrimSpace(in.Authorization) == "" {
		return nil, errors.New("schema_version, authorized scope, target and authorization reference required")
	}
	if len(in.Observations) == 0 {
		return nil, errors.New("no evidence observations")
	}
	values := map[string]string{}
	for _, o := range in.Observations {
		choices, ok := allowed[o.Key]
		if !ok {
			return nil, fmt.Errorf("unknown evidence key %q", o.Key)
		}
		if !contains(choices, o.Value) {
			return nil, fmt.Errorf("invalid value for %q", o.Key)
		}
		if _, seen := values[o.Key]; seen {
			return nil, fmt.Errorf("duplicate or conflicting observation for %q", o.Key)
		}
		if len(o.EvidenceSHA256) != 64 || strings.ToLower(o.EvidenceSHA256) != o.EvidenceSHA256 {
			return nil, fmt.Errorf("invalid evidence SHA256 for %q", o.Key)
		}
		path, err := safeFile(root, o.Source)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", o.Key, err)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		h := sha256.Sum256(b)
		if hex.EncodeToString(h[:]) != o.EvidenceSHA256 {
			return nil, fmt.Errorf("evidence hash mismatch for %q", o.Key)
		}
		values[o.Key] = o.Value
	}
	return values, nil
}
func evaluate(in Input, b []byte, values map[string]string) Report {
	hash := sha256.Sum256(b)
	out := Report{SchemaVersion: 1, Requirement: "R2", Scope: in.Scope, Target: in.Target, InputSHA256: hex.EncodeToString(hash[:]), Decision: "review_required", Limitations: []string{
		"Operator-supplied configuration evidence is not independently verified by this offline tool.",
		"CGI argument injection, memory corruption, stale worker state, and PHP2Shell exploitation are not attempted or confirmed.",
		"A passed control in a named deployment does not establish vulnerability absence elsewhere.",
	}}
	makeArea := func(id string, required []string, fn func(map[string]string) string, limitation string) {
		a := Area{ID: id, Classification: "unverified", Limitations: limitation}
		for _, k := range required {
			if v, ok := values[k]; ok {
				a.Observed = append(a.Observed, k+"="+v)
			} else {
				a.Missing = append(a.Missing, k)
			}
		}
		if len(a.Missing) == 0 {
			a.Classification = fn(values)
		}
		sort.Strings(a.Observed)
		sort.Strings(a.Missing)
		out.Reviews = append(out.Reviews, a)
	}
	makeArea("cgi_argument_handling", []string{"php_sapi", "cgi_handler_exposed", "cgi_argument_controls", "cgi_force_redirect"}, func(v map[string]string) string {
		if v["php_sapi"] == "cgi-fcgi" && v["cgi_handler_exposed"] == "yes" && v["cgi_argument_controls"] == "unprotected" {
			return "prerequisites_indicated"
		}
		if v["cgi_handler_exposed"] == "no" || v["cgi_argument_controls"] == "protected" {
			return "mitigation_observed_in_scope"
		}
		return "unverified"
	}, "CGI argument parsing behavior and specific CVE applicability require independently reviewed deployment evidence.")
	makeArea("multipart_session_progress", []string{"file_uploads", "session_upload_progress_enabled", "session_upload_progress_cleanup"}, func(v map[string]string) string {
		if v["file_uploads"] == "on" && v["session_upload_progress_enabled"] == "on" && v["session_upload_progress_cleanup"] == "off" {
			return "prerequisites_indicated"
		}
		if v["file_uploads"] == "off" || v["session_upload_progress_enabled"] == "off" {
			return "mitigation_observed_in_scope"
		}
		return "unverified"
	}, "Configuration alone does not establish exploitable multipart parsing or stale state.")
	// Native tests are optional and must not be inferred from memory limits,
	// userland counters, worker PIDs, or absent evidence. Explicit unknown
	// states are accepted, but never promoted into positive/negative proof.
	makeArea("worker_state", []string{"worker_isolation_test"}, func(v map[string]string) string {
		switch v["worker_isolation_test"] {
		case "failed":
			return "isolation_anomaly_reported"
		case "passed":
			return "isolation_test_passed_in_scope"
		case "inconclusive":
			return "inconclusive"
		default:
			return "not_assessed"
		}
	}, "Worker isolation evidence requires independently validated benign native instrumentation; a worker PID or PHP static counter is insufficient and does not prove memory safety.")
	makeArea("memory_handling", []string{"memory_limit", "memory_safety_test"}, func(v map[string]string) string {
		switch v["memory_safety_test"] {
		case "failed":
			return "test_anomaly_reported"
		case "passed":
			return "test_passed_in_scope"
		case "inconclusive":
			return "inconclusive"
		default:
			return "not_assessed"
		}
	}, "Resource limits and memory usage are not memory-safety instrumentation; passed/failed assertions require separate independently reviewed native evidence.")
	// A missing native test is explicitly unassessed, not a failed or passed
	// check. Maintain Missing fields to show which input is needed.
	for i := range out.Reviews {
		a := &out.Reviews[i]
		if (a.ID == "worker_state" && !contains(a.Missing, "worker_isolation_test")) ||
			(a.ID == "memory_handling" && !contains(a.Missing, "memory_safety_test")) {
			continue
		}
		if a.ID == "worker_state" || a.ID == "memory_handling" {
			a.Classification = "not_assessed"
		}
	}

	return out
}
func run(input, root, output string) error {
	b, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	var in Input
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return err
	}
	values, err := validate(in, root)
	if err != nil {
		return err
	}
	out := evaluate(in, b, values)
	raw, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return err
	}
	// Output intentionally omits source evidence contents and authorization reference.
	if err := os.WriteFile(output, append(raw, '\n'), 0600); err != nil {
		return err
	}
	fmt.Printf("R2 assessment: %s; %d review areas; %s\n", out.Decision, len(out.Reviews), output)
	return nil
}
func main() {
	input := flag.String("input", "", "input JSON with provenance-backed observations")
	root := flag.String("root", ".", "root directory containing evidence files")
	output := flag.String("output", "r2-review.json", "review report")
	flag.Parse()
	if *input == "" {
		fmt.Fprintln(os.Stderr, "-input is required")
		os.Exit(2)
	}
	if err := run(*input, *root, *output); err != nil {
		fmt.Fprintln(os.Stderr, "R2 review rejected:", err)
		os.Exit(1)
	}
	// The report is deliberately review_required; a successful analysis command is not a release approval.
}
