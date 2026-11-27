// v1scope is an offline, fail-closed v1.0.0 requirements traceability gate.
// It does not scan targets or infer mentor approval from successful lab tests.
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

type Entry struct {
	ID                string   `json:"id"`
	Requirement       string   `json:"requirement"`
	Source            string   `json:"source"`
	Status            string   `json:"status"` // pending | accepted
	Evidence          []string `json:"evidence"`
	EvidenceSHA256    []string `json:"evidence_sha256"`
	TestEvidence      []string `json:"test_evidence"`
	Reviewer          string   `json:"reviewer"`
	ReviewedAt        string   `json:"reviewed_at"`
	ApprovalReference string   `json:"approval_reference"`
}
type Contract struct {
	SchemaVersion int     `json:"schema_version"`
	Baseline      string  `json:"baseline"`
	Entries       []Entry `json:"entries"`
}
type Finding struct {
	ID      string   `json:"id"`
	Status  string   `json:"status"`
	Reasons []string `json:"reasons,omitempty"`
}
type Outcome struct {
	Status   string    `json:"status"`
	Total    int       `json:"total"`
	Accepted int       `json:"accepted"`
	Results  []Finding `json:"results"`
}

var mentorAreas = []string{"R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8", "R9"}
var mentorModules = []string{"M1", "M2", "M3", "M4", "M5", "M6"}
var planning = []string{"P01_go_cli", "P02_modular_operators", "P03_yaml_json_workflows", "P04_dynamic_vulnerability_addition", "P05_dynamic_selection", "P06_conditional_execution", "P07_multistep_chaining", "P08_exploitability", "P09_cve_updates", "P10_authorization_budgets", "P11_evidence_integrity", "P12_auth_sessions", "P13_real_php_compatibility", "P14_windows_linux", "P15_reporting", "P16_documentation_tests"}

func required() []string {
	v := append([]string{}, mentorAreas...)
	v = append(v, mentorModules...)
	return append(v, planning...)
}
func template() Contract {
	c := Contract{SchemaVersion: 1, Baseline: "Mentor Project 4 + original Vulnora non-LLM planning; LLM after v1.0.0"}
	titles := map[string]string{
		"R1": "File inclusion", "R2": "Memory handling, stale state, multipart/session progress, CGI argument handling", "R3": "File upload policy and execution", "R4": "PHP deserialization", "R5": "Command injection", "R6": "SQL injection", "R7": "Path traversal", "R8": "Authentication and session", "R9": "PHP configuration exposure",
		"M1": "Website reconnaissance", "M2": "Current PHP CVE and advisory intelligence", "M3": "Nine-area pattern detection", "M4": "Non-destructive validation", "M5": "Evidence-based exploitability and risk", "M6": "Reports with URL, category, evidence, confidence, impact, remediation",
		"P01_go_cli": "Go CLI", "P02_modular_operators": "Modular Go operator registry", "P03_yaml_json_workflows": "YAML/JSON workflow support", "P04_dynamic_vulnerability_addition": "Add vulnerability assessments without core rewrites", "P05_dynamic_selection": "Automatic workflow selection", "P06_conditional_execution": "Conditional execution and bounded branching", "P07_multistep_chaining": "Multi-step multi-vulnerability chaining", "P08_exploitability": "Prerequisite and exploitability classification", "P09_cve_updates": "Scheduled or repeatable advisory update mechanism", "P10_authorization_budgets": "Explicit authorization, safe budgets and fail-closed behavior", "P11_evidence_integrity": "Evidence provenance and SHA256", "P12_auth_sessions": "Authenticated assessment and session handling", "P13_real_php_compatibility": "Approved differing PHP deployments", "P14_windows_linux": "Native Windows and Linux tests", "P15_reporting": "Actionable JSON/Markdown/HTML reporting", "P16_documentation_tests": "Documentation and release regression tests",
	}
	for _, id := range required() {
		src := "user_plan"
		if strings.HasPrefix(id, "R") || strings.HasPrefix(id, "M") {
			src = "mentor_document"
		}
		c.Entries = append(c.Entries, Entry{ID: id, Requirement: titles[id], Source: src, Status: "pending", Evidence: []string{}, EvidenceSHA256: []string{}, TestEvidence: []string{}})
	}
	return c
}
func safePath(root, path string) (string, error) {
	if path == "" || filepath.IsAbs(path) {
		return "", errors.New("empty or absolute path")
	}
	cleaned := filepath.Clean(path)
	if cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(filepath.Separator)) {
		return "", errors.New("path escape")
	}
	full := filepath.Join(root, cleaned)
	resolved, err := filepath.EvalSymlinks(full)
	if err != nil {
		return "", err
	}
	base, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", err
	}
	relative, err := filepath.Rel(base, resolved)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return "", errors.New("symlink path escape")
	}
	return resolved, nil
}
func evaluate(c Contract, root string) Outcome {
	result := Outcome{Status: "review_required"}
	expected := required()
	result.Total = len(expected)
	unique := map[string]bool{}
	expectedSet := map[string]bool{}
	for _, id := range expected {
		expectedSet[id] = true
	}
	entries := map[string]Entry{}
	problems := map[string][]string{}
	if c.SchemaVersion != 1 {
		problems["schema"] = []string{"unsupported schema_version"}
	}
	for _, entry := range c.Entries {
		if !expectedSet[entry.ID] {
			problems[entry.ID] = append(problems[entry.ID], "unexpected requirement ID")
			continue
		}
		if unique[entry.ID] {
			problems[entry.ID] = append(problems[entry.ID], "duplicate requirement ID")
		}
		unique[entry.ID] = true
		entries[entry.ID] = entry
	}
	for _, id := range expected {
		entry, ok := entries[id]
		reasons := append([]string{}, problems[id]...)
		if !ok {
			reasons = append(reasons, "required item missing")
		}
		if ok {
			reference := template()
			var baseline Entry
			for _, r := range reference.Entries {
				if r.ID == id {
					baseline = r
					break
				}
			}
			if entry.Requirement != baseline.Requirement || entry.Source != baseline.Source {
				reasons = append(reasons, "requirement/source differs from locked baseline")
			}
			if entry.Status != "pending" && entry.Status != "accepted" {
				reasons = append(reasons, "unsupported status")
			}
			if entry.Status == "pending" {
				reasons = append(reasons, "not accepted")
			}
			if entry.Status == "accepted" {
				if strings.TrimSpace(entry.Reviewer) == "" || strings.TrimSpace(entry.ReviewedAt) == "" || strings.TrimSpace(entry.ApprovalReference) == "" {
					reasons = append(reasons, "reviewer, review date and approval reference required")
				}
				if len(entry.Evidence) == 0 || len(entry.TestEvidence) == 0 || len(entry.Evidence) != len(entry.EvidenceSHA256) {
					reasons = append(reasons, "source evidence, hashes and test evidence required")
				}
				for i, p := range entry.Evidence {
					full, err := safePath(root, p)
					if err != nil {
						reasons = append(reasons, fmt.Sprintf("invalid source %q: %v", p, err))
						continue
					}
					b, err := os.ReadFile(full)
					if err != nil {
						reasons = append(reasons, "unreadable source "+p)
						continue
					}
					if i >= len(entry.EvidenceSHA256) {
						continue
					}
					expectedHash := entry.EvidenceSHA256[i]
					if len(expectedHash) != 64 {
						reasons = append(reasons, "invalid SHA256 for "+p)
						continue
					}
					if _, err := hex.DecodeString(expectedHash); err != nil {
						reasons = append(reasons, "invalid SHA256 for "+p)
						continue
					}
					h := fmt.Sprintf("%x", sha256.Sum256(b))
					if !strings.EqualFold(h, expectedHash) {
						reasons = append(reasons, "SHA256 mismatch for "+p)
					}
				}
				for _, p := range entry.TestEvidence {
					if _, err := safePath(root, p); err != nil {
						reasons = append(reasons, "missing/unsafe test evidence "+p)
					}
				}
			}
		}
		status := "review_required"
		if len(reasons) == 0 {
			status = "accepted"
			result.Accepted++
		}
		result.Results = append(result.Results, Finding{ID: id, Status: status, Reasons: reasons})
	}
	if len(problems["schema"]) > 0 {
		result.Results = append(result.Results, Finding{ID: "schema", Status: "failed", Reasons: problems["schema"]})
	}
	for id, rs := range problems {
		if id != "schema" && !expectedSet[id] {
			result.Results = append(result.Results, Finding{ID: id, Status: "failed", Reasons: rs})
		}
	}
	sort.Slice(result.Results, func(i, j int) bool { return result.Results[i].ID < result.Results[j].ID })
	if result.Accepted == result.Total && len(problems) == 0 && len(c.Entries) == result.Total {
		result.Status = "ready_for_release_review"
	}
	return result
}
func main() {
	initPath := flag.String("init", "", "write a new unapproved requirements template")
	contract := flag.String("contract", "release/v1-scope.json", "requirements manifest")
	root := flag.String("root", ".", "evidence root")
	output := flag.String("output", "release/v1-scope-result.json", "result path")
	flag.Parse()
	if *initPath != "" {
		data, _ := json.MarshalIndent(template(), "", "  ")
		if err := os.WriteFile(*initPath, append(data, '\n'), 0600); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		return
	}
	raw, err := os.ReadFile(*contract)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	var c Contract
	if err = json.Unmarshal(raw, &c); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	out := evaluate(c, *root)
	data, _ := json.MarshalIndent(out, "", "  ")
	if err = os.WriteFile(*output, append(data, '\n'), 0600); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	fmt.Printf("v1 scope: %s %d/%d accepted; result %s\n", out.Status, out.Accepted, out.Total, *output)
	if out.Status != "ready_for_release_review" {
		os.Exit(1)
	}
}
