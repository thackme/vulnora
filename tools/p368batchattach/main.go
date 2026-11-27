// p368batchattach imports the already completed authorized Windows batch into
// the original v0.99.48 deployment manifest. It performs no HTTP or approvals.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

type scan struct {
	Target     string `json:"target"`
	Status     string `json:"status"`
	Scope      string `json:"scope"`
	AuthStatus string `json:"auth_status"`
	Stats      struct {
		Errors int `json:"errors"`
		Active int `json:"active_requests"`
	} `json:"stats"`
	Findings []struct {
		RuleID string `json:"rule_id"`
		Status string `json:"status"`
	} `json:"findings"`
	ParameterAssessments []struct {
		Workflow string `json:"workflow"`
		Outcome  string `json:"outcome"`
	} `json:"parameter_assessments"`
	ChainAssessments []struct {
		RuleID   string `json:"rule_id"`
		Status   string `json:"status"`
		StageOne string `json:"stage_one"`
		StageTwo string `json:"stage_two"`
	} `json:"chain_assessments"`
	WorkflowOutcomes []struct {
		ID      string `json:"id"`
		Outcome string `json:"outcome"`
	} `json:"workflow_outcomes"`
	Observations []struct {
		RuleID string `json:"rule_id"`
		Name   string `json:"name"`
	} `json:"observations"`
}
type entry struct {
	File       string `json:"file"`
	SHA256     string `json:"sha256"`
	Target     string `json:"target"`
	ScanStatus string `json:"scan_status"`
}
type bundle struct {
	SchemaVersion int               `json:"schema_version"`
	DeploymentID  string            `json:"deployment_id"`
	Environment   map[string]string `json:"environment"`
	Evidence      []entry           `json:"evidence"`
}
type deployment struct {
	ID             string   `json:"id"`
	Runtime        string   `json:"runtime"`
	Target         string   `json:"target"`
	Authorized     bool     `json:"authorized"`
	Executed       bool     `json:"executed"`
	EvidenceFile   string   `json:"evidence_file"`
	EvidenceSHA256 string   `json:"evidence_sha256"`
	CheckIDs       []string `json:"check_ids"`
	Reviewer       string   `json:"reviewer"`
}
type manifest struct {
	SchemaVersion int          `json:"schema_version"`
	Deployments   []deployment `json:"deployments"`
}

var names = []string{"php-general", "php-fi-positive", "php-fi-secure", "r3-upload-policy", "r4-deserialization-controls", "r8-session-lifecycle", "php-verified-chain", "dvwa-authorized-auto"}

const deploymentID = "p368-authorized-eight-scan-batch"
const bundleName = "p368-automatic-attached-bundle.json"
const outputManifest = "v09948-deployments-p368-automatic.json"

func digest(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func hasParam(s scan, id string, outcomes ...string) bool {
	for _, a := range s.ParameterAssessments {
		if a.Workflow == id {
			for _, o := range outcomes {
				if a.Outcome == o {
					return true
				}
			}
		}
	}
	return false
}
func hasFinding(s scan, id, status string) bool {
	for _, f := range s.Findings {
		if f.RuleID == id && f.Status == status {
			return true
		}
	}
	return false
}
func hasTraversalObservation(s scan) bool {
	for _, o := range s.Observations {
		if o.RuleID == "generic-path-traversal" || strings.HasPrefix(o.Name, "Controlled relative path traversal canary response") {
			return true
		}
	}
	return false
}
func hasWorkflow(s scan, id string, outcomes ...string) bool {
	for _, w := range s.WorkflowOutcomes {
		if w.ID == id {
			for _, o := range outcomes {
				if w.Outcome == o {
					return true
				}
			}
		}
	}
	return false
}
func loopback(t string) bool {
	u, err := url.Parse(t)
	return err == nil && u.Scheme == "http" && u.User == nil && u.Port() != "" && net.ParseIP(u.Hostname()) != nil && net.ParseIP(u.Hostname()).IsLoopback()
}
func validate(name string, raw []byte, dvwaTarget string) (scan, error) {
	var s scan
	if err := json.Unmarshal(raw, &s); err != nil {
		return s, err
	}
	if s.Status != "completed" || s.Scope != "path" || s.Stats.Errors != 0 || s.Stats.Active < 1 {
		return s, errors.New("scan must be completed, path scoped, have zero errors and active probes")
	}
	if name == "dvwa-authorized-auto" {
		if dvwaTarget == "" || s.Target != dvwaTarget || s.AuthStatus != "authenticated_verified_with_cookie" {
			return s, errors.New("DVWA must exactly match approved target and have verified cookie-dependent authentication")
		}
		u, err := url.Parse(s.Target)
		if err != nil || u.Scheme != "http" || u.User != nil || u.Hostname() == "" {
			return s, errors.New("invalid DVWA URL")
		}
		ip := net.ParseIP(u.Hostname())
		if ip == nil || !ip.IsPrivate() {
			return s, errors.New("DVWA evidence requires private IPv4/IPv6 lab address")
		}
	} else if !loopback(s.Target) {
		return s, errors.New("PHP fixture must be local HTTP loopback")
	}
	switch name {
	case "php-general":
		if !hasWorkflow(s, "php-header-workflow", "result_observed") && !hasFinding(s, "php-version-header", "potential") && !hasFinding(s, "php-header-workflow", "potential") {
			return s, errors.New("missing R9 PHP technology disclosure evidence")
		}
	case "php-fi-positive":
		if !hasFinding(s, "fi-canary", "confirmed") || (!hasWorkflow(s, "generic-path-traversal", "applicability_observed", "observed", "result_observed") && !hasTraversalObservation(s)) {
			return s, errors.New("missing R1 confirmed canary or R7 positive workflow")
		}
	case "php-fi-secure":
		if hasFinding(s, "fi-canary", "confirmed") || hasParam(s, "generic-path-traversal", "observed") || hasTraversalObservation(s) {
			return s, errors.New("secure FI fixture unexpectedly reports positive traversal")
		}
	case "r3-upload-policy":
		if !hasParam(s, "r3-generic-upload-policy-bounded", "retrieval_and_php_extension_denied") {
			return s, errors.New("missing R3 retrieval plus .php extension denial proof")
		}
	case "r4-deserialization-controls":
		if !hasParam(s, "r4-php-serialized-post-bounded", "observed") {
			return s, errors.New("missing R4 bounded object/scalar/malformed control proof")
		}
	case "r8-session-lifecycle":
		if !hasParam(s, "r8-controlled-session-lifecycle", "controls_observed") && !hasWorkflow(s, "r8-controlled-session-lifecycle", "result_observed", "controls_observed") {
			return s, errors.New("missing R8 lifecycle control proof")
		}
	case "php-verified-chain":
		ok := false
		for _, c := range s.ChainAssessments {
			if c.RuleID == "php-cross-weakness-vulnerable" && c.Status == "verified" && c.StageOne == "verified" && c.StageTwo == "verified" {
				ok = true
			}
		}
		if !ok {
			return s, errors.New("missing fully verified two-stage chain")
		}
	case "dvwa-authorized-auto":
		if !hasFinding(s, "r5-dvwa-command-bounded", "confirmed") || !hasParam(s, "dvwa-sql-blind-status", "observed") {
			return s, errors.New("missing DVWA R5 confirmed and R6 observed controls")
		}
	default:
		return s, errors.New("unsupported scan name")
	}
	return s, nil
}
func generate(root, inputDir, source, dvwaTarget string) error {
	rawManifest, err := os.ReadFile(source)
	if err != nil {
		return err
	}
	var m manifest
	if err = json.Unmarshal(rawManifest, &m); err != nil {
		return err
	}
	if m.SchemaVersion != 1 || len(m.Deployments) == 0 {
		return errors.New("invalid existing manifest")
	}
	for _, d := range m.Deployments {
		if d.ID == deploymentID {
			return errors.New("batch already attached to input manifest")
		}
	}
	b := bundle{SchemaVersion: 1, DeploymentID: deploymentID, Environment: map[string]string{"os": "Windows host (operator-reported)", "sapi": "PHP built-in server for localhost fixtures; Apache PHP DVWA; not independently verified", "web_server": "local PHP fixtures and authorized private DVWA"}}
	type staged struct {
		name string
		data []byte
	}
	var out []staged
	for _, name := range names {
		bytes, err := os.ReadFile(filepath.Join(inputDir, name+".json"))
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		s, err := validate(name, bytes, dvwaTarget)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		dest := "p368-automatic-attached-" + name + ".json"
		b.Evidence = append(b.Evidence, entry{File: dest, SHA256: digest(bytes), Target: s.Target, ScanStatus: s.Status})
		out = append(out, staged{dest, bytes})
	}
	bb, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	m.Deployments = append(m.Deployments, deployment{ID: deploymentID, Runtime: "Windows controlled PHP fixtures plus authenticated DVWA (batch; not native memory proof)", Target: dvwaTarget, Authorized: true, Executed: true, EvidenceFile: bundleName, EvidenceSHA256: digest(bb), CheckIDs: []string{"R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8", "R9"}, Reviewer: "self-review-pending-independent-approval"})
	mb, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	out = append(out, staged{bundleName, bb})
	manifestPath := filepath.Join(root, "release", outputManifest)
	for _, f := range out {
		p := filepath.Join(root, f.name)
		if _, err := os.Stat(p); err == nil {
			return fmt.Errorf("refusing overwrite %s", p)
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	if _, err := os.Stat(manifestPath); err == nil {
		return fmt.Errorf("refusing overwrite %s", manifestPath)
	} else if !os.IsNotExist(err) {
		return err
	}
	if err = os.MkdirAll(filepath.Dir(manifestPath), 0755); err != nil {
		return err
	}
	for _, f := range out {
		if err = os.WriteFile(filepath.Join(root, f.name), f.data, 0600); err != nil {
			return err
		}
	}
	if err = os.WriteFile(manifestPath, mb, 0600); err != nil {
		return err
	}
	fmt.Printf("Validated eight completed reports, attached one integrity-checked deployment: %s; approvals unchanged.\n", manifestPath)
	return nil
}
func main() {
	root := flag.String("root", ".", "repository root")
	input := flag.String("scans", "p368-automatic-results", "directory of eight finished JSON scans")
	source := flag.String("manifest", "release/v09948-deployments-p368-chain.json", "existing seven-deployment acceptance manifest")
	dvwa := flag.String("dvwa-target", "", "exact authorized private DVWA target URL")
	flag.Parse()
	s := *source
	if !filepath.IsAbs(s) {
		s = filepath.Join(*root, s)
	}
	if strings.TrimSpace(*dvwa) == "" {
		fmt.Fprintln(os.Stderr, "-dvwa-target is required")
		os.Exit(1)
	}
	if err := generate(*root, *input, s, *dvwa); err != nil {
		fmt.Fprintln(os.Stderr, "P368 batch attachment failed:", err)
		os.Exit(1)
	}
}
