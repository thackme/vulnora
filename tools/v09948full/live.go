package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// Live evidence is presented alongside historical counts, never merged into them.
// The mapping is an explicit allowlist, not a substring heuristic that could
// misclassify arbitrary third-party workflow IDs.
type LiveEntry struct {
	File       string `json:"file"`
	SHA256     string `json:"sha256"`
	Target     string `json:"target"`
	ScanStatus string `json:"scan_status"`
}
type EvidenceBundle struct {
	SchemaVersion int    `json:"schema_version"`
	DeploymentID  string `json:"deployment_id"`
	Environment   struct {
		OS         string `json:"os"`
		WebServer  string `json:"web_server"`
		PHPVersion string `json:"php_version"`
		SAPI       string `json:"sapi"`
	} `json:"environment"`
	Evidence []LiveEntry `json:"evidence"`
}
type liveFinding struct {
	RuleID     string   `json:"rule_id"`
	Status     string   `json:"status"`
	URL        string   `json:"url"`
	DetectedBy []string `json:"detected_by"`
}
type liveAssessment struct {
	Workflow string `json:"workflow"`
	Outcome  string `json:"outcome"`
	URL      string `json:"url"`
	Reason   string `json:"reason"`
}
type liveWorkflow struct {
	ID      string `json:"id"`
	Outcome string `json:"outcome"`
	Reason  string `json:"reason"`
}
type liveAdvisory struct {
	ID                   string   `json:"id"`
	ObservedVersion      string   `json:"observed_version"`
	VersionStatus        string   `json:"version_status"`
	ExposureStatus       string   `json:"exposure_status"`
	Confidence           string   `json:"confidence"`
	Reason               string   `json:"reason"`
	ConditionsUnverified []string `json:"conditions_unverified"`
}
type liveChain struct {
	RuleID   string `json:"rule_id"`
	Kind     string `json:"kind"`
	Status   string `json:"status"`
	StageOne string `json:"stage_one"`
	StageTwo string `json:"stage_two"`
	URL      string `json:"url"`
}
type liveScan struct {
	ChainAssessments     []liveChain      `json:"chain_assessments"`
	Target               string           `json:"target"`
	Status               string           `json:"status"`
	Scope                string           `json:"scope"`
	Findings             []liveFinding    `json:"findings"`
	ParameterAssessments []liveAssessment `json:"parameter_assessments"`
	WorkflowOutcomes     []liveWorkflow   `json:"workflow_outcomes"`
	AdvisoryAssessments  []liveAdvisory   `json:"advisory_assessments"`
}
type LiveEvidence struct {
	DeploymentID         string   `json:"deployment_id"`
	File                 string   `json:"file"`
	SHA256               string   `json:"sha256"`
	Target               string   `json:"target"`
	ScanStatus           string   `json:"scan_status"`
	Scope                string   `json:"scope"`
	CheckID              string   `json:"check_id"`
	WorkflowID           string   `json:"workflow_id"`
	EvidenceKind         string   `json:"evidence_kind"`
	Outcome              string   `json:"outcome"`
	ResourceURL          string   `json:"resource_url,omitempty"`
	Note                 string   `json:"note,omitempty"`
	AdvisoryID           string   `json:"advisory_id,omitempty"`
	ObservedVersion      string   `json:"observed_version,omitempty"`
	VersionStatus        string   `json:"version_status,omitempty"`
	Confidence           string   `json:"confidence,omitempty"`
	ConditionsUnverified []string `json:"conditions_unverified,omitempty"`
}

var liveWorkflowAreas = map[string]string{
	"fi-canary": "R1", "generic-path-traversal": "R7",
	"r2-cgi-prerequisite": "R2", "r2-session-upload-progress": "R2", "php2shell-memory-advisory": "R2", "php2shell-stale-state-advisory": "R2",
	"r3-mutillidae-upload-bounded":            "R3",
	"r3-generic-upload-policy-bounded":        "R3",
	"approved-upload-public-retrieval":        "R3",
	"approved-upload-public-retrieval-secure": "R3", "r4-serialization-input-surface": "R4",
	"php-controlled-deserialization-vulnerable": "R4", "php-controlled-deserialization-secure": "R4",
	"r4-php-serialized-post-bounded": "R4",
	"r5-dvwa-command-bounded":        "R5", "php-controlled-command-secure": "R5", "generic-sql-get": "R6", "generic-sql-post": "R6",
	"r8-authentication-form-surface": "R8", "r8-session-access-evidence": "R8", "r8-controlled-session-lifecycle": "R8",
	"phpinfo-workflow": "R9", "php-header-workflow": "R9",
}

func safePlainFile(s string) bool {
	return s != "" && s != "." && s != ".." && filepath.Base(s) == s && !strings.ContainsAny(s, "/\\:")
}
func validateHash(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}
func sameTarget(scan, expected string) bool {
	a, err := url.Parse(scan)
	if err != nil || a.Scheme == "" || a.Host == "" || a.User != nil {
		return false
	}
	b, err := url.Parse(expected)
	if err != nil || b.Scheme == "" || b.Host == "" || b.User != nil {
		return false
	}
	return a.String() == b.String()
}
func loadLiveBundle(root string, dep Deployment) ([]LiveEvidence, error) {
	if !safePlainFile(dep.EvidenceFile) || !validateHash(dep.EvidenceSHA256) {
		return nil, fmt.Errorf("invalid deployment bundle filename or hash")
	}
	var b EvidenceBundle
	if _, err := load(filepath.Join(root, dep.EvidenceFile), &b); err != nil {
		return nil, fmt.Errorf("deployment bundle: %w", err)
	}
	if b.SchemaVersion != 1 || b.DeploymentID != dep.ID || len(b.Evidence) == 0 {
		return nil, fmt.Errorf("bundle schema/deployment mismatch or no evidence")
	}
	// The bundle's environment is descriptive only; it does not prove another runtime.
	checks := map[string]bool{}
	for _, id := range dep.CheckIDs {
		if id != "R2" && id != "R9" && id != "R1" && id != "R3" && id != "R4" && id != "R5" && id != "R6" && id != "R7" && id != "R8" {
			return nil, fmt.Errorf("unsupported check id %q", id)
		}
		checks[id] = true
	}
	seen := map[string]bool{}
	var out []LiveEvidence
	for _, e := range b.Evidence {
		if !safePlainFile(e.File) || !validateHash(e.SHA256) || seen[e.File] {
			return nil, fmt.Errorf("unsafe, duplicate or invalid live evidence entry %q", e.File)
		}
		seen[e.File] = true
		raw, err := os.ReadFile(filepath.Join(root, e.File))
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", e.File, err)
		}
		got := sha256.Sum256(raw)
		if !strings.EqualFold(hex.EncodeToString(got[:]), e.SHA256) {
			return nil, fmt.Errorf("live report hash mismatch: %s", e.File)
		}
		var s liveScan
		if err = json.Unmarshal(raw, &s); err != nil {
			return nil, fmt.Errorf("invalid live scan %s: %w", e.File, err)
		}
		if s.Status != "completed" || e.ScanStatus != s.Status || !sameTarget(s.Target, e.Target) {
			return nil, fmt.Errorf("scan status/target mismatch for %s", e.File)
		}
		if s.Scope != "host" && s.Scope != "path" && s.Scope != "origin" {
			return nil, fmt.Errorf("unrecognized scope for %s", e.File)
		}
		// Map explicit assessment and workflow identities; no extrapolation from
		// HTTP codes, severity strings, or generic verification flags.
		add := func(id, kind, outcome, resource, note string) {
			area := liveWorkflowAreas[id]
			if area == "" || !checks[area] {
				return
			}
			out = append(out, LiveEvidence{DeploymentID: dep.ID, File: e.File, SHA256: e.SHA256, Target: s.Target, ScanStatus: s.Status, Scope: s.Scope, CheckID: area, WorkflowID: id, EvidenceKind: kind, Outcome: outcome, ResourceURL: resource, Note: note})
		}
		for _, w := range s.WorkflowOutcomes {
			add(w.ID, "workflow_outcome", w.Outcome, "", w.Reason)
		}
		advisoryWorkflows := map[string]string{
			"CVE-2026-109618": "php2shell-memory-advisory",
			"CVE-2026-109619": "php2shell-stale-state-advisory",
		}

		for _, a := range s.AdvisoryAssessments {
			workflowID, supported := advisoryWorkflows[a.ID]
			if !supported || !checks["R2"] {
				continue
			}

			// Preserve only explicitly supported, non-confirmatory outcomes.
			// Version correlation must never become an exploitability claim.
			switch a.ExposureStatus {
			case "potential", "not_assessed", "not_affected", "not_demonstrated":
			default:
				return nil, fmt.Errorf(
					"unsupported R2 advisory exposure status %q for %s",
					a.ExposureStatus, a.ID,
				)
			}

			if a.ExposureStatus == "potential" &&
				(a.ObservedVersion == "" ||
					a.VersionStatus != "upstream_affected_range") {
				return nil, fmt.Errorf(
					"incomplete potential advisory evidence for %s", a.ID,
				)
			}

			out = append(out, LiveEvidence{
				DeploymentID:         dep.ID,
				File:                 e.File,
				SHA256:               e.SHA256,
				Target:               s.Target,
				ScanStatus:           s.Status,
				Scope:                s.Scope,
				CheckID:              "R2",
				WorkflowID:           workflowID,
				EvidenceKind:         "advisory_assessment",
				Outcome:              a.ExposureStatus,
				AdvisoryID:           a.ID,
				ObservedVersion:      a.ObservedVersion,
				VersionStatus:        a.VersionStatus,
				Confidence:           a.Confidence,
				ConditionsUnverified: a.ConditionsUnverified,
				Note:                 a.Reason,
			})
		}
		// Only the specifically reviewed, two-stage PHP fixture is mapped to
		// the R1 and R6 *control evidence* areas. This is not an arbitrary
		// chain-to-vulnerability promotion and never grants approval.
		for _, chain := range s.ChainAssessments {
			if chain.RuleID != "php-cross-weakness-vulnerable" || chain.Kind != "chain" || chain.Status != "verified" || chain.StageOne != "verified" || chain.StageTwo != "verified" {
				continue
			}
			for _, area := range []string{"R1", "R6"} {
				if !checks[area] {
					continue
				}
				out = append(out, LiveEvidence{DeploymentID: dep.ID, File: e.File, SHA256: e.SHA256, Target: s.Target, ScanStatus: s.Status, Scope: s.Scope, CheckID: area, WorkflowID: chain.RuleID, EvidenceKind: "chain_control", Outcome: "verified", ResourceURL: chain.URL, Note: "verified controlled PHP file-read -> read-only SQL fixture data handoff; no general exploitability or independent acceptance"})
			}
		}
		for _, a := range s.ParameterAssessments {
			add(a.Workflow, "parameter_assessment", a.Outcome, a.URL, a.Reason)
		}
		for _, f := range s.Findings {
			// Only confirmed findings are confirmed; a workflow result_observed is not.
			id := f.RuleID
			if id == "" && len(f.DetectedBy) == 1 {
				id = f.DetectedBy[0]
			}
			add(id, "finding", f.Status, f.URL, "")
		}
	}
	return out, nil
}
