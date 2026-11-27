package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
)

// Coverage is supplementary evidence: the purpose-built PHP lab is NOT a target
// assessment. The hash binds the imported bytes without changing source reports.
type coverageCheck struct {
	ID           string `json:"id"`
	Requirement  string `json:"requirement"`
	Status       string `json:"status"`
	HTTPRequests int    `json:"http_requests"`
}
type coverageFile struct {
	Version     string          `json:"version"`
	Scope       string          `json:"scope"`
	Target      string          `json:"target"`
	Decision    string          `json:"decision"`
	Requests    int             `json:"requests"`
	MaxRequests int             `json:"max_requests"`
	Checks      []coverageCheck `json:"checks"`
	Limitations []string        `json:"limitations"`
}
type runtimePrerequisites struct {
	SAPIObservation         string `json:"sapi_observation"`
	CGIArgumentInjection    string `json:"cgi_argument_injection"`
	WorkerStateCorruption   string `json:"worker_state_corruption"`
	StaleRequestState       string `json:"stale_request_state"`
	PHP2ShellExploitability string `json:"php2shell_exploitability"`
}
type coverageReview struct {
	Status               string               `json:"status"`
	Scope                string               `json:"scope"`
	Target               string               `json:"target"`
	SourceFile           string               `json:"source_file"`
	SourceSHA256         string               `json:"source_sha256"`
	VerifiedChecks       int                  `json:"verified_checks"`
	RequestCount         int                  `json:"request_count"`
	RequirementIDs       []string             `json:"requirement_ids"`
	Limitations          []string             `json:"limitations"`
	RuntimePrerequisites runtimePrerequisites `json:"runtime_prerequisites"`
}

var expectedCoverage = map[string]string{
	"R2_runtime_prerequisite":   "R2",
	"R3_public_upload_control":  "R3",
	"R3_private_upload_control": "R3",
	"R3_php_execution_control":  "R3",
	"R3_php_rejection_control":  "R3",
	"R4_positive_negative":      "R4",
	"R7_outside_root_marker":    "R7",
	"R8_anonymous_controls":     "R8",
	"R8_authenticated_controls": "R8",
}

func reviewCoverage(path string) (coverageReview, error) {
	out := coverageReview{Status: "failed"}
	raw, err := os.ReadFile(path)
	if err != nil {
		return out, err
	}
	// Parse JSON with optional Windows UTF-8 BOM, but digest untouched bytes.
	payload := raw
	if len(payload) >= 3 && payload[0] == 0xef && payload[1] == 0xbb && payload[2] == 0xbf {
		payload = payload[3:]
	}
	var c coverageFile
	if err := json.Unmarshal(payload, &c); err != nil {
		return out, fmt.Errorf("invalid fixture coverage JSON: %w", err)
	}
	u, err := url.Parse(c.Target)
	if err != nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" || net.ParseIP(u.Hostname()) == nil || u.Port() == "" || u.Path != "" || u.RawQuery != "" || u.User != nil || u.Fragment != "" {
		return out, fmt.Errorf("fixture coverage target must be literal loopback http://127.0.0.1:<port>")
	}
	if c.Version != "0.99.37-coverage" || c.Scope != "purpose_built_local_php_fixture_only" || c.Decision != "passed_scoped" {
		return out, fmt.Errorf("unexpected coverage version, scope, or decision")
	}
	if c.Requests != 22 || c.MaxRequests != 22 || len(c.Checks) != len(expectedCoverage) {
		return out, fmt.Errorf("fixture coverage count or request budget mismatch")
	}
	seen := map[string]bool{}
	total := 0
	for _, ck := range c.Checks {
		req, known := expectedCoverage[ck.ID]
		if !known || seen[ck.ID] || ck.Requirement != req || ck.Status != "passed" || ck.HTTPRequests <= 0 {
			return out, fmt.Errorf("unknown, duplicate, incorrectly mapped or failing coverage check: %q", ck.ID)
		}
		seen[ck.ID] = true
		total += ck.HTTPRequests
	}
	if len(seen) != len(expectedCoverage) || total != c.Requests {
		return out, fmt.Errorf("coverage request accounting mismatch")
	}
	for _, r := range []string{"R2:", "R3:", "R4:", "R7:", "R8:"} {
		found := false
		for _, limit := range c.Limitations {
			if strings.HasPrefix(limit, r) && strings.Contains(limit, "NOT assessed") {
				found = true
			}
		}
		if !found {
			return out, fmt.Errorf("missing explicit non-applicability limitation for %s", r)
		}
	}
	digest := sha256.Sum256(raw)
	out = coverageReview{Status: "passed_scoped", Scope: c.Scope, Target: c.Target, SourceFile: path, SourceSHA256: hex.EncodeToString(digest[:]), VerifiedChecks: len(c.Checks), RequestCount: c.Requests, RequirementIDs: []string{"R2", "R3", "R4", "R7", "R8"}, Limitations: c.Limitations, RuntimePrerequisites: runtimePrerequisites{SAPIObservation: "php-cli-server fixture only", CGIArgumentInjection: "not_assessed", WorkerStateCorruption: "not_assessed", StaleRequestState: "not_assessed", PHP2ShellExploitability: "not_assessed"}}
	return out, nil
}
