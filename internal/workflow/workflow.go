// Package workflow implements Vulnora's declarative check executor.
// YAML support intentionally uses a restricted subset with no implicit code execution.
package workflow

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/thackme/vulnora/internal/jsoninput"
	"github.com/thackme/vulnora/internal/operations"
	authops "github.com/thackme/vulnora/internal/operations/authops"
	"github.com/thackme/vulnora/internal/operations/contract"
	responseops "github.com/thackme/vulnora/internal/operations/response"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Aliases retain compatibility for callers and existing Go tests.
type Response = contract.Response
type Fetch = contract.Fetch
type Step = contract.Step
type Operation = contract.Operation
type Registry = contract.Registry

type Result struct {
	ConfirmedWhen string `json:"confirmed_when"`
	Status        string `json:"status"`
}
type Definition struct {
	VulnerabilityID           string `json:"vulnerability_id,omitempty"`
	Kind                      string `json:"kind,omitempty"`
	Requires                  string `json:"requires,omitempty"`
	Provides                  string `json:"provides,omitempty"`
	ForEach                   string `json:"for_each,omitempty"`
	CandidateParameters       string `json:"candidate_parameters,omitempty"`
	CandidatePaths            string `json:"candidate_paths,omitempty"`
	ExcludeCandidatePaths     string `json:"exclude_candidate_paths,omitempty"`
	ContextRequiredParameters string `json:"context_required_parameters,omitempty"`
	ID                        string `json:"id"`
	Name                      string `json:"name"`
	Severity                  string `json:"severity"`
	Description               string `json:"description"`
	Remediation               string `json:"remediation"`
	// Author-declared classification. It labels the finding and report; it
	// is not extra proof.
	CWE        string `json:"cwe,omitempty"`
	OWASP      string `json:"owasp,omitempty"`
	Area       string `json:"area,omitempty"`
	References string `json:"references,omitempty"`
	Tags       string `json:"tags,omitempty"`
	Steps      []Step `json:"steps"`
	Result     Result `json:"result"`
}

// IsBoundedSQLPOST identifies the bounded SQL POST observation
// capability independently of the workflow definition ID.
func (d Definition) IsBoundedSQLPOST() bool {
	if d.ForEach != "post_form" || d.Kind != "observation" {
		return false
	}
	for _, step := range d.Steps {
		if step.Use == "verify.sql_boolean_post" {
			return true
		}
	}
	return false
}

// IsBoundedSQLGET identifies the fixed, non-destructive SQL observation
// operation by capability and execution mode rather than a workflow ID.
// Definition.Validate enforces its exact two-step sequence and observed-only result.
func (d Definition) IsBoundedSQLGET() bool {
	if d.ForEach != "get_parameter" || d.Kind != "observation" {
		return false
	}
	for _, step := range d.Steps {
		if step.Use == "verify.sql_boolean_get" || step.Use == "verify.sql_error_get" {
			return true
		}
	}
	return false
}

type EvidenceRecord struct {
	Operation                    string   `json:"operation"`
	Observation                  string   `json:"observation"`
	RequestMethod                string   `json:"request_method,omitempty"`
	HTTPStatus                   int      `json:"http_status,omitempty"`
	BaselineStatus               int      `json:"baseline_status,omitempty"`
	BodySHA256                   string   `json:"body_sha256,omitempty"`
	BaselineBodySHA256           string   `json:"baseline_body_sha256,omitempty"`
	ReflectionContext            string   `json:"reflection_context,omitempty"`
	InputStep                    string   `json:"input_step,omitempty"`
	BaselineStep                 string   `json:"baseline_step,omitempty"`
	PolicyOutcome                string   `json:"policy_outcome,omitempty"`
	ExpectedAccess               string   `json:"expected_access,omitempty"`
	ResourceURL                  string   `json:"resource_url,omitempty"`
	TestedContext                string   `json:"tested_context,omitempty"`
	ReferenceContext             string   `json:"reference_context,omitempty"`
	IdentityContext              string   `json:"identity_context,omitempty"`
	IdentityEndpoint             string   `json:"identity_endpoint,omitempty"`
	IdentityVerified             bool     `json:"identity_verified,omitempty"`
	IdentityAssurance            string   `json:"identity_assurance,omitempty"`
	TestedProofStep              string   `json:"tested_proof_step,omitempty"`
	ReferenceProofStep           string   `json:"reference_proof_step,omitempty"`
	TimeoutOutcome               string   `json:"timeout_outcome,omitempty"`
	TimeoutReason                string   `json:"timeout_reason,omitempty"`
	TimeoutMode                  string   `json:"timeout_mode,omitempty"`
	PolicySeconds                int      `json:"policy_seconds,omitempty"`
	ElapsedSeconds               float64  `json:"elapsed_seconds,omitempty"`
	IntermediateStatus           int      `json:"intermediate_status,omitempty"`
	IntermediateElapsedSeconds   float64  `json:"intermediate_elapsed_seconds,omitempty"`
	SemanticCounts               []int    `json:"semantic_record_counts,omitempty"`
	SemanticDigests              []string `json:"semantic_record_digests,omitempty"`
	SemanticRelationshipVerified bool     `json:"semantic_controls_verified,omitempty"`
}

// VerificationScope describes the limit of an authorization conclusion.
// Marker-based proofs cannot independently assert a person's real identity.
type VerificationScope struct {
	Scope                      string   `json:"scope"`
	IdentityAssurance          string   `json:"identity_assurance"`
	ProductionIdentityVerified bool     `json:"production_identity_verified"`
	PolicyOutcome              string   `json:"policy_outcome"`
	ExpectedAccess             string   `json:"expected_access"`
	ResourceURL                string   `json:"resource_url"`
	TestedContext              string   `json:"tested_context"`
	ReferenceContext           string   `json:"reference_context"`
	IdentityEndpoints          []string `json:"identity_endpoints"`
	ProofSteps                 []string `json:"proof_steps"`
}
type Finding struct {
	StageOne                                                                       string `json:"stage_one,omitempty"`
	StageTwo                                                                       string `json:"stage_two,omitempty"`
	VulnerabilityID                                                                string `json:"vulnerability_id,omitempty"`
	ID, Name, Severity, Status, URL, Parameter, Evidence, Description, Remediation string
	Kind                                                                           string             `json:"kind,omitempty"`
	Requires                                                                       []string           `json:"requires,omitempty"`
	Provides                                                                       []string           `json:"provides,omitempty"`
	EvidenceRecords                                                                []EvidenceRecord   `json:"evidence_records,omitempty"`
	Verification                                                                   *VerificationScope `json:"verification,omitempty"`
	CWE                                                                            string             `json:"cwe,omitempty"`
	OWASP                                                                          string             `json:"owasp,omitempty"`
	Area                                                                           string             `json:"area,omitempty"`
	References                                                                     []string           `json:"references,omitempty"`
}

func DefaultRegistry() Registry { return operations.DefaultRegistry() }

func (d Definition) Validate(reg Registry) error {
	if d.Kind != "" && d.Kind != "vulnerability" && d.Kind != "observation" && d.Kind != "chain" {
		return errors.New("kind must be vulnerability, observation or chain")
	}
	if d.Kind == "observation" && (d.Provides != "" || d.VulnerabilityID != "" || d.Result.Status == "confirmed") {
		return errors.New("observation cannot claim vulnerability identity, confirmation, or capability")
	}
	if d.VulnerabilityID != "" && !regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,95}$`).MatchString(d.VulnerabilityID) {
		return errors.New("invalid vulnerability_id")
	}
	if d.ID == "" || d.Name == "" || len(d.Steps) == 0 || len(d.Steps) > 16 {
		return errors.New("workflow requires id, name, and 1-16 steps")
	}
	if err := d.validateMetadata(); err != nil {
		return err
	}
	// Keep serialized-object probing limited to the fixed property-free lab canary.
	controlledCommand := false
	controlledSQL := false
	controlledDeserialization := false
	for _, step := range d.Steps {
		if step.Use == "verify.command_injection_lab" {
			controlledCommand = true
		}
		if step.Use == "verify.php_sql_boolean" {
			controlledSQL = true
		}
		if step.Use == "verify.php_deserialization_canary" {
			controlledDeserialization = true
		}
	}
	if controlledCommand {
		allowed := map[string]bool{"VULNORA_CMD_BASE": true, "VULNORA_CMD_UNRELATED": true, "VULNORA_CMD_BASE && echo VULNORA_CMD_EXEC_2026": true}
		for _, step := range d.Steps {
			if step.Use == "http.get" && step.Path != "./command-vulnerable.php" && step.Path != "./command-secure.php" {
				return errors.New("command proof only permits named local PHP fixtures")
			}
			if step.Use == "http.parameter_replace" && (step.Parameter != "input" || !allowed[step.Value]) {
				return errors.New("command proof only permits fixed harmless inputs")
			}
			if step.Use == "http.request" && step.Method != "GET" {
				return errors.New("command proof permits GET only")
			}
		}
	}
	if controlledDeserialization {
		allowed := map[string]bool{
			`s:4:"safe";`:                  true,
			`O:16:"VulnoraLabCanary":0:{}`: true,
			"VULNORA_MALFORMED_CONTROL":    true,
		}
		for _, step := range d.Steps {
			if step.Use == "http.parameter_replace" && (step.Parameter != "data" || !allowed[step.Value]) {
				return errors.New("deserialization workflow only permits fixed benign lab inputs")
			}
			if step.Use == "http.request" && step.Method != "GET" {
				return errors.New("deserialization workflow permits GET only")
			}
		}
	}
	if controlledSQL {
		allowed := map[string]bool{"1": true, "99999": true, "1 AND 1=1": true, "1 AND 1=2": true}
		for _, step := range d.Steps {
			if step.Use == "http.parameter_replace" && !(d.Kind == "chain" && step.Parameter == "page" && step.Value == "../../chain-private/chain-key.txt") && !((step.Parameter == "item" && allowed[step.Value]) || portableSQLControl(d, step)) {
				return errors.New("SQL workflow only permits fixed boolean lab inputs")
			}
			if step.Use == "http.request" && step.Method != "GET" {
				return errors.New("SQL proof permits GET only")
			}
		}
	}
	if d.Kind == "chain" {
		if d.VulnerabilityID != "" || d.Provides != "" || d.Requires != "" || d.Result.Status != "verified" || d.Result.ConfirmedWhen != "chain_proof" || len(d.Steps) != 16 {
			return errors.New("chain workflow requires fixed 16-step lab verification without vulnerability or capability assertion")
		}
		// Prevent using this restricted chain type with arbitrary endpoints,
		// query values, or non-lab operations.
		required := []string{"http.get", "http.parameter_replace", "http.request", "response.chain_token_extract", "http.get", "http.chain_token_bind", "http.parameter_replace", "http.request", "http.parameter_replace", "http.request", "http.parameter_replace", "http.request", "http.parameter_replace", "http.request", "verify.php_sql_boolean", "verify.chain_dependency"}
		for i, step := range d.Steps {
			if step.Use != required[i] {
				return fmt.Errorf("chain step %d does not match approved lab sequence", i)
			}
			if step.Use == "http.get" && (i == 0 && step.Path != "./chain/read-vulnerable.php" && step.Path != "./chain/read-secure.php" || i == 4 && step.Path != "./chain/sql-vulnerable.php" && step.Path != "./chain/sql-secure.php") {
				return errors.New("chain HTTP endpoints restricted to fixtures")
			}
			if i == 1 && (step.Parameter != "page" || step.Value != "../../chain-private/chain-key.txt") {
				return errors.New("chain traversal path not approved")
			}
			if step.Use == "http.parameter_replace" && i > 1 && (step.Parameter != "item" || !(step.Value == "1" || step.Value == "99999" || step.Value == "1 AND 1=2" || step.Value == "1 AND 1=1")) {
				return errors.New("unapproved chain SQL input")
			}
			if step.Use == "http.request" && step.Method != "GET" {
				return errors.New("chain requests must be GET")
			}
		}
	}
	// Private DVWA workflow is intentionally a fixed, bounded, read-only SQL
	// observation with one separately approved security-setting POST.
	hasDVWASecurity := false
	for _, step := range d.Steps {
		if step.Use == "auth.dvwa_security_low" {
			hasDVWASecurity = true
		}
	}
	if hasDVWASecurity {
		if d.Kind != "observation" || d.Result.Status != "observed" || d.Provides != "" || d.VulnerabilityID != "" || len(d.Steps) != 14 {
			return errors.New("DVWA lab workflow must be a 14-step observation")
		}
		expected := []string{"auth.form_login", "auth.verify_session", "auth.dvwa_security_low", "http.request", "http.form_get_url", "http.parameter_replace", "http.request", "http.parameter_replace", "http.request", "http.parameter_replace", "http.request", "http.parameter_replace", "http.request", "verify.sql_semantic_controls"}
		// Input provenance is fixed: an assessment may not replace its verified
		// login/security prerequisites or borrow controls from unrelated steps.
		if d.Steps[1].Input != d.Steps[0].SaveAs || d.Steps[2].Input != d.Steps[0].SaveAs || d.Steps[2].Baseline != d.Steps[1].SaveAs || d.Steps[4].Input != d.Steps[3].SaveAs {
			return errors.New("DVWA authentication and form prerequisites must originate from prior steps")
		}
		for i := 5; i < 13; i += 2 {
			if d.Steps[i].Input != d.Steps[4].SaveAs || d.Steps[i+1].Input != d.Steps[i].SaveAs {
				return errors.New("DVWA SQL control must use selected form URL and matching HTTP request")
			}
		}
		proof := d.Steps[13]
		if proof.ReferenceProof != d.Steps[6].SaveAs || proof.Input != d.Steps[8].SaveAs || proof.Baseline != d.Steps[10].SaveAs || proof.TestedProof != d.Steps[12].SaveAs || d.Result.ConfirmedWhen != proof.SaveAs {
			return errors.New("DVWA semantic verifier requires its four ordered control responses")
		}
		for i, step := range d.Steps {
			if step.Use != expected[i] {
				return errors.New("DVWA workflow step order is restricted")
			}
			if step.Use == "http.request" && (step.Method != "GET" || step.AuthContext != "workflow_session") {
				return errors.New("DVWA SQL controls require isolated-session GET only")
			}
			if step.Use == "http.parameter_replace" {
				approved := map[string]bool{"1": true, "1' AND '1'='1": true, "1' AND '1'='2": true, "99999": true}
				if step.Parameter != "id" || !approved[step.Value] {
					return errors.New("unapproved DVWA SQL control")
				}
			}
			if step.Use == "auth.form_login" && step.Path != "./login.php" {
				return errors.New("DVWA login path must be ./login.php")
			}
			if step.Use == "auth.verify_session" && step.Path != "./index.php" {
				return errors.New("DVWA protected verification must use ./index.php")
			}
			if i == 4 && (step.Parameter != "id" || step.Value != "") {
				return errors.New("DVWA SQL binding must use the approved id and Submit fields")
			}
			if i == 3 && step.Path != "./vulnerabilities/sqli/" {
				return errors.New("DVWA SQL form path is fixed to approved module")
			}
		}
	}
	seen := map[string]bool{}
	for i, s := range d.Steps {
		if _, ok := reg[s.Use]; !ok {
			return fmt.Errorf("step %d: unsupported operation %q", i, s.Use)
		}
		if s.SaveAs == "" || seen[s.SaveAs] {
			return fmt.Errorf("step %d: missing or duplicate save_as", i)
		}
		switch s.Use {
		case "verify.r8_authorization_fixture":
			if d.ID != "r8-controlled-authorization" || d.Kind != "observation" || d.Result.Status != "observed" || d.Result.ConfirmedWhen != s.SaveAs || len(d.Steps) != 1 || d.ForEach != "" || d.Requires != "" || d.Provides != "" || d.VulnerabilityID != "" || s.Path != "" || s.Method != "" || s.Body != "" || s.Input != "" || s.Value != "" || s.AuthContext != "" || s.Parameter != "" {
				return fmt.Errorf("step %d: restricted R8 authorization fixture definition invalid", i)
			}
		case "verify.r8_lifecycle_fixture":
			if d.ID != "r8-controlled-session-lifecycle" || d.Kind != "observation" || d.Result.Status != "observed" || d.Result.ConfirmedWhen != s.SaveAs || len(d.Steps) != 1 || d.ForEach != "" || d.Requires != "" || d.Provides != "" || d.VulnerabilityID != "" || s.Path != "" || s.Method != "" || s.Body != "" || s.Input != "" || s.Value != "" || s.AuthContext != "" || s.Baseline != "" || s.TestedProof != "" || s.Header != "" || s.BodyInput != "" || s.Parameter != "" || s.DenyMarker != "" || s.ReferenceProof != "" || s.ExpectedAccess != "" || s.Seconds != 0 || s.Status != 0 || s.Mode != "" {
				return fmt.Errorf("step %d: restricted R8 lifecycle fixture definition invalid", i)
			}
		case "advisory.upstream_affected":
			if d.Kind != "observation" || d.Result.Status != "observed" || len(d.Steps) != 1 ||
				!regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`).MatchString(s.Value) ||
				s.Path != "" || s.Input != "" || s.Header != "" || s.Body != "" || s.Method != "" || s.Parameter != "" || s.Baseline != "" || s.AuthContext != "" || d.ForEach != "" || d.Requires != "" || d.Provides != "" {
				return fmt.Errorf("step %d: advisory assessment must be a single read-only observation with a CVE id", i)
			}
		case "auth.form_login":
			if d.Kind != "observation" || s.AuthContext != "workflow_session" || s.Path == "" || unsafePath(s.Path) || !strings.HasSuffix(strings.ToLower(s.Path), "/login.php") || s.Input != "" || s.Value != "" || s.Body != "" {
				return fmt.Errorf("step %d: form login requires an approved relative login.php path and isolated workflow session", i)
			}
		case "auth.verify_session":
			if d.Kind != "observation" || !seen[s.Input] || s.Path == "" || unsafePath(s.Path) || s.AuthContext != "workflow_session" || s.Value == "" || len(s.Value) > 128 {
				return fmt.Errorf("step %d: session verification requires prior login, scoped protected path and expected marker", i)
			}
		case "auth.dvwa_security_low":
			if d.Kind != "observation" || !seen[s.Input] || !seen[s.Baseline] || s.AuthContext != "workflow_session" || s.Value != "low" || s.Path != "" {
				return fmt.Errorf("step %d: approved DVWA security operation requires verified session and Low only", i)
			}
		case "http.form_get_url":
			if d.Kind != "observation" || !seen[s.Input] || s.Parameter == "" || len(s.Parameter) > 64 || !regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_]{0,63}$`).MatchString(s.Parameter) || len(s.Value) > 64 || (s.Value != "" && !regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_]{0,63}$`).MatchString(s.Value)) || s.Path != "" {
				return fmt.Errorf("step %d: GET form selection requires an approved parameter and bounded submit-field name", i)
			}
		case "http.request":
			if s.AuthContext != "" && !regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`).MatchString(s.AuthContext) {
				return fmt.Errorf("step %d: invalid auth_context", i)
			}
			if s.Method != "GET" && s.Method != "POST" {
				return fmt.Errorf("step %d: http.request method must be GET or POST", i)
			}
			if s.Input != "" {
				if !seen[s.Input] || s.Path != "" {
					return fmt.Errorf("step %d: invalid request input", i)
				}
			} else if s.Path == "" || (s.Path != "@candidate" && unsafePath(s.Path)) {
				return fmt.Errorf("step %d: unsafe request path", i)
			}
			if len(s.Body) > 2048 || strings.ContainsAny(s.Header+s.Value, "\r\n") {
				return fmt.Errorf("step %d: invalid request fields", i)
			}
			if s.Header != "" && s.Header != "Content-Type" && s.Header != "Accept" {
				return fmt.Errorf("step %d: request header not allowed", i)
			}
			if s.BodyInput != "" && (!seen[s.BodyInput] || s.Body != "" || s.Method != "POST") {
				return fmt.Errorf("step %d: invalid body_input", i)
			}
			if s.Method == "GET" && s.Body != "" {
				return fmt.Errorf("step %d: GET request body not supported", i)
			}
		case "response.post_session_policy":
			if !seen[s.Input] || !seen[s.Baseline] || !seen[s.TestedProof] || len(s.Value) < 12 || len(s.Value) > 128 || !strings.HasPrefix(s.Value, "VULNORA_POST_") {
				return fmt.Errorf("step %d: POST session policy requires three response steps and a harmless marker", i)
			}
		case "response.chain_token_extract":
			if !seen[s.Input] || !seen[s.Baseline] {
				return fmt.Errorf("step %d: missing chain source responses", i)
			}
		case "http.chain_token_bind":
			if !seen[s.Input] || !seen[s.Baseline] {
				return fmt.Errorf("step %d: missing SQL base or chain token", i)
			}
		case "verify.chain_dependency":
			if !seen[s.Input] || !seen[s.Baseline] {
				return fmt.Errorf("step %d: missing two chain stage proofs", i)
			}
		case "http.form_extract", "http.form_action":
			if !seen[s.Input] || s.Value == "" || len(s.Value) > 256 || unsafePath(s.Value) && !strings.HasPrefix(s.Value, "./") {
				return fmt.Errorf("step %d: invalid approved form extraction", i)
			}
		case "http.form_refresh":
			if !seen[s.Input] || s.AuthContext != "workflow_session" || s.Path == "" || unsafePath(s.Path) || len(s.Path) > 256 || len(s.Value) < 8 || len(s.Value) > 128 || strings.ContainsAny(s.Value, "\r\n") {
				return fmt.Errorf("step %d: unsafe or unapproved form refresh", i)
			}
		case "http.form_field_replace":
			if !seen[s.Input] || s.Parameter == "" || s.Value == "" || len(s.Value) > 128 || strings.ContainsAny(s.Value, "\r\n") {
				return fmt.Errorf("step %d: invalid form field mutation", i)
			}
		case "http.multipart_encode":
			if s.Parameter != "file" || s.Value != "vulnora-proof.txt" || len(s.Body) < 12 || len(s.Body) > 128 || !strings.HasPrefix(s.Body, "VULNORA_") || strings.ContainsAny(s.Body, "\r\n") {
				return fmt.Errorf("step %d: invalid controlled multipart marker", i)
			}
		case "http.form_encode":
			if s.Body == "" || len(s.Body) > 2048 {
				return fmt.Errorf("step %d: invalid form data", i)
			}
		case "http.get":
			if s.Input != "" {
				if !seen[s.Input] || s.Path != "" {
					return fmt.Errorf("step %d: invalid dynamic request input", i)
				}
			} else if s.Path == "" || (s.Path != "@candidate" && unsafePath(s.Path)) {
				return fmt.Errorf("step %d: unsafe request path", i)
			}
		case "http.parameter_replace":
			if !seen[s.Input] || s.Parameter == "" || strings.ContainsAny(s.Parameter, "\r\n") || s.Value == "" {
				return fmt.Errorf("step %d: invalid parameter mutation", i)
			}
		case "http.parameter_remove":
			if !seen[s.Input] || s.Parameter == "" || strings.ContainsAny(s.Parameter, "\r\n") {
				return fmt.Errorf("step %d: invalid parameter removal", i)
			}
		case "response.phpinfo_public":
			// Only the fixed anonymous GET workflow may claim public PHPinfo exposure.
			if d.ID != "phpinfo-workflow" || d.Kind == "observation" || d.VulnerabilityID != "" || d.ForEach != "" || d.Provides != "" || d.Requires != "" || len(d.Steps) != 2 || i != 1 || d.Result.Status != "confirmed" || d.Result.ConfirmedWhen != s.SaveAs || d.Steps[0].Use != "http.request" || d.Steps[0].Method != "GET" || d.Steps[0].AuthContext != "anonymous" || d.Steps[0].Path != "./phpinfo.php" || d.Steps[0].Header != "" || d.Steps[0].Body != "" || d.Steps[0].Input != "" || d.Steps[0].BodyInput != "" || s.Input != d.Steps[0].SaveAs || s.Path != "" || s.Value != "" || s.Method != "" || s.AuthContext != "" || s.Body != "" || s.Header != "" || s.Parameter != "" {
				return errors.New("public PHPinfo verification requires an exact anonymous GET and signature check")
			}
		case "verify.traversal_canary":
			if d.ID != "generic-path-traversal" || d.ForEach != "file_parameter" || d.Kind != "observation" || d.Result.Status != "observed" || len(d.Steps) != 4 || i != 3 || !seen[s.Input] || !seen[s.Baseline] || s.Parameter != "@parameter" || s.Value != "@fi_marker" || d.Steps[0].Use != "http.get" || d.Steps[0].Path != "@candidate" || d.Steps[1].Use != "http.parameter_replace" || d.Steps[1].Input != d.Steps[0].SaveAs || d.Steps[1].Parameter != "@parameter" || d.Steps[1].Value != "@fi_canary" || d.Steps[2].Use != "http.get" || d.Steps[2].Input != d.Steps[1].SaveAs || d.Steps[2].Path != "" || s.Input != d.Steps[0].SaveAs || s.Baseline != d.Steps[2].SaveAs || d.Result.ConfirmedWhen != s.SaveAs {
				return errors.New("traversal canary must use the fixed four-step observation sequence")
			}
		case "verify.session_evidence":
			// Correlate pre-existing authenticated-vs-anonymous evidence only;
			// the workflow cannot initiate requests or assert a vulnerability.
			if d.ForEach != "session_evidence" || d.Kind != "observation" ||
				d.VulnerabilityID != "" || d.Provides != "" || d.Requires != "" ||
				len(d.Steps) != 1 || i != 0 || d.Result.Status != "observed" ||
				d.Result.ConfirmedWhen != s.SaveAs || s.Value != "cookie_dependent_access" ||
				s.Path != "" || s.Input != "" || s.Body != "" || s.Parameter != "" ||
				s.Method != "" || s.AuthContext != "" || s.Baseline != "" ||
				s.ReferenceProof != "" || s.Header != "" || s.BodyInput != "" ||
				s.TestedProof != "" || s.ExpectedAccess != "" || s.DenyMarker != "" ||
				s.Status != 0 || s.Seconds != 0 || s.Mode != "" {
				return errors.New("session evidence requires one fixed read-only correlation step")
			}
		case "verify.r3_application_upload":
			// The operator obtains the exact approved form and bounded benign
			// request settings at runtime, never from declarative step fields.
			// It is observation-only: upload success cannot assert PHP execution.
			if d.ID != "r3-application-upload" || d.ForEach != "form_surface" ||
				d.Kind != "observation" || d.VulnerabilityID != "" ||
				d.Requires != "" || d.Provides != "" || len(d.Steps) != 1 || i != 0 ||
				d.Result.Status != "observed" || d.Result.ConfirmedWhen != s.SaveAs ||
				s.Value != "" || s.Path != "" || s.Input != "" || s.Body != "" ||
				s.Parameter != "" || s.Method != "" || s.AuthContext != "" ||
				s.Baseline != "" || s.ReferenceProof != "" || s.Header != "" ||
				s.BodyInput != "" || s.TestedProof != "" || s.ExpectedAccess != "" ||
				s.DenyMarker != "" || s.Status != 0 || s.Seconds != 0 || s.Mode != "" ||
				s.FalseHTTPStatus != 0 || s.RegionTag != "" || s.ReflectionPrefix != "" {
				return fmt.Errorf("step %d: generic R3 application upload requires one approved observation-only form operation", i)
			}
		case "verify.generic_upload_policy_controls":
			if d.ForEach != "form_surface" || d.Kind != "observation" || d.VulnerabilityID != "" || d.Provides != "" || len(d.Steps) != 1 || i != 0 || d.Result.Status != "observed" || d.Result.ConfirmedWhen != s.SaveAs || s.Value != "r3_approved_lab" || s.Path != "" || s.Input != "" || s.Body != "" || s.Parameter != "" || s.Method != "" || s.AuthContext != "" || s.Baseline != "" || s.ReferenceProof != "" || s.Header != "" || s.BodyInput != "" || s.TestedProof != "" || s.ExpectedAccess != "" || s.DenyMarker != "" || s.Status != 0 || s.Seconds != 0 || s.Mode != "" {
				return errors.New("R3 generic upload policy requires one fixed lab observation operation")
			}
		case "verify.php_serialized_post_controls":
			// Exact-form, operator-owned, fixed benign inputs only. No YAML
			// payload injection, target binding or vulnerability confirmation.
			if d.ForEach != "form_surface" || d.Kind != "observation" || d.VulnerabilityID != "" || d.Provides != "" || len(d.Steps) != 1 || i != 0 || d.Result.Status != "observed" || d.Result.ConfirmedWhen != s.SaveAs || s.Value != "r4_approved_lab" || s.Path != "" || s.Input != "" || s.Body != "" || s.Parameter != "" || s.Method != "" || s.AuthContext != "" || s.Baseline != "" || s.ReferenceProof != "" || s.Header != "" || s.BodyInput != "" || s.TestedProof != "" || s.ExpectedAccess != "" || s.DenyMarker != "" || s.Status != 0 || s.Seconds != 0 || s.Mode != "" {
				return errors.New("R4 POST controls require one fixed observation operation")
			}
		case "verify.form_surface":
			// An inspection of already-discovered, value-free form metadata.
			// The step must not contain arbitrary URLs, payloads or requests.
			if d.ForEach != "form_surface" || d.Kind != "observation" || d.VulnerabilityID != "" ||
				d.Provides != "" || len(d.Steps) != 1 || i != 0 ||
				d.Result.Status != "observed" || d.Result.ConfirmedWhen != s.SaveAs ||
				(s.Value != "upload" && s.Value != "authentication" && s.Value != "serialized_input") ||
				s.Path != "" || s.Input != "" || s.Body != "" || s.Parameter != "" ||
				s.Method != "" || s.AuthContext != "" || s.Baseline != "" || s.ReferenceProof != "" ||
				s.Header != "" || s.BodyInput != "" || s.TestedProof != "" ||
				s.ExpectedAccess != "" || s.DenyMarker != "" || s.Status != 0 || s.Seconds != 0 || s.Mode != "" {
				return errors.New("form surface requires a single read-only metadata observation step")
			}
		case "verify.r6_sqlite_lab":
			// Definition selects a pre-registered Go operator. It cannot supply
			// arbitrary URLs, SQL inputs, credentials or a proof classification.
			if d.Kind != "vulnerability" || d.VulnerabilityID != "php.sql_injection_bounded_sqlite_lab" ||
				d.ForEach != "" || d.Requires != "" || d.Provides != "" ||
				len(d.Steps) != 1 || i != 0 || d.Result.Status != "confirmed" ||
				d.Result.ConfirmedWhen != s.SaveAs || s.SaveAs != "verified" ||
				s.Path != "" || s.Input != "" || s.Value != "" || s.Body != "" ||
				s.Method != "" || s.AuthContext != "" || s.Parameter != "" ||
				s.Header != "" || s.BodyInput != "" || s.Baseline != "" ||
				s.ReferenceProof != "" || s.TestedProof != "" || s.ExpectedAccess != "" ||
				s.DenyMarker != "" || s.Status != 0 || s.Seconds != 0 || s.Mode != "" {
				return errors.New("R6 SQLite confirmation requires one fixed authorized lab operator")
			}
		case "verify.r2_session_progress":
			// Fixed observation only; no user-supplied HTTP inputs or hidden workflow payloads.
			if d.ID != "r2-session-upload-progress" || d.Kind != "observation" || d.VulnerabilityID != "" || d.ForEach != "" || d.Requires != "" || d.Provides != "" || len(d.Steps) != 1 || i != 0 || d.Result.Status != "observed" || d.Result.ConfirmedWhen != s.SaveAs || s.Value != "config_probe" || s.Path != "" || s.Input != "" || s.Body != "" || s.Parameter != "" || s.Method != "" || s.AuthContext != "" || s.Baseline != "" || s.ReferenceProof != "" || s.Header != "" || s.BodyInput != "" || s.TestedProof != "" || s.ExpectedAccess != "" || s.DenyMarker != "" || s.Status != 0 || s.Seconds != 0 || s.Mode != "" {
				return errors.New("R2 session-progress fixture requires one fixed, non-exploitative observation step")
			}
		case "verify.cve_2024_4577_marker", "verify.cve_2017_9841_marker":
			// The only eligible definitions are the installed fixed, no-shell
			// code-execution marker proofs. No YAML-provided request or payload
			// input may affect either operator.
			expectedID, expectedVulnerability := "", ""
			if s.Use == "verify.cve_2024_4577_marker" {
				expectedID, expectedVulnerability = "cve-2024-4577-php-cgi-marker", "php.cgi.argument_injection"
			} else {
				expectedID, expectedVulnerability = "cve-2017-9841-phpunit-marker", "phpunit.eval_stdin.rce"
			}
			if d.ID != expectedID || d.VulnerabilityID != expectedVulnerability ||
				d.Kind != "vulnerability" || d.Severity != "critical" ||
				d.CWE != "CWE-94" || d.Result.Status != "confirmed" ||
				d.Result.ConfirmedWhen != "verified" || len(d.Steps) != 1 ||
				i != 0 || d.ForEach != "" || d.Requires != "" || d.Provides != "" ||
				d.CandidatePaths != "" || d.CandidateParameters != "" ||
				s != (Step{Use: s.Use, SaveAs: "verified"}) {
				return errors.New("CVE marker proof must be the fixed one-step non-configurable verified operator")
			}
		case "verify.cgi_prerequisite":
			if d.Kind != "observation" || d.VulnerabilityID != "" || d.ForEach != "" || d.Provides != "" || len(d.Steps) != 1 || i != 0 || d.Result.Status != "observed" || d.Result.ConfirmedWhen != s.SaveAs || s.Value != "plain_get" || s.Path != "" || s.Input != "" || s.Body != "" || s.Parameter != "" || s.Method != "" || s.AuthContext != "" || s.Baseline != "" || s.ReferenceProof != "" || s.Header != "" || s.BodyInput != "" || s.TestedProof != "" || s.ExpectedAccess != "" || s.DenyMarker != "" || s.Status != 0 || s.Seconds != 0 || s.Mode != "" {
				return errors.New("CGI prerequisite requires one exact, non-exploitative observation step")
			}
		case "verify.mutillidae_upload_bounded":
			// Only controlled, inert policy verification on the fixed private
			// Mutillidae lab; no arbitrary target, filename or payload in YAML.
			if d.Kind != "observation" || d.VulnerabilityID != "" || d.ForEach != "" ||
				d.Provides != "" || len(d.Steps) != 1 || i != 0 ||
				d.Result.Status != "observed" || d.Result.ConfirmedWhen != s.SaveAs ||
				s.Value != "validated" || s.Path != "" || s.Input != "" || s.Body != "" ||
				s.Parameter != "" || s.Method != "" || s.AuthContext != "" ||
				s.Baseline != "" || s.ReferenceProof != "" || s.Header != "" ||
				s.BodyInput != "" || s.TestedProof != "" || s.ExpectedAccess != "" ||
				s.DenyMarker != "" || s.Status != 0 || s.Seconds != 0 || s.Mode != "" {
				return errors.New("Mutillidae upload policy requires one fixed bounded observation step")
			}
		case "verify.dvwa_command_bounded":
			// Only the fixed preexisting low-security, private DVWA laboratory
			// verifier may be selected declaratively. Never interpret a YAML
			// command payload or arbitrary target.
			if d.Kind != "vulnerability" || d.VulnerabilityID != "php.command_injection" ||
				d.ForEach != "" || len(d.Steps) != 1 || i != 0 ||
				d.Result.Status != "confirmed" || d.Result.ConfirmedWhen != s.SaveAs ||
				s.Value != "low" || s.Input != "" || s.Path != "" ||
				s.Body != "" || s.Parameter != "" || s.Method != "" || s.AuthContext != "" {
				return errors.New("DVWA command proof requires fixed one-step bounded lab workflow")
			}
		case "verify.command_injection_lab":
			if !seen[s.Input] || !seen[s.Baseline] || !seen[s.ReferenceProof] || s.Parameter != "input" || s.Value != "VULNORA_CMD_EXEC_2026" || s.DenyMarker != "VULNORA_CMD_BASE" {
				return fmt.Errorf("step %d: invalid controlled command proof", i)
			}
		case "verify.browser_xss_execution":
			if !seen[s.Input] || s.Parameter != "q" || s.Value != "VULNORA_XSS_EXEC_2026" {
				return fmt.Errorf("step %d: invalid lab browser execution verification", i)
			}
		case "verify.html_marker":
			if d.Kind != "observation" || d.Result.Status != "observed" || d.Provides != "" || d.VulnerabilityID != "" || !seen[s.Input] || len(s.Value) < 3 || len(s.Value) > 128 || strings.ContainsAny(s.Value, "\r\n") || s.Path != "" {
				return fmt.Errorf("step %d: HTML prerequisite marker requires a prior response and a bounded literal marker in an observation workflow", i)
			}
		case "verify.sql_boolean_post":
			if !d.IsBoundedSQLPOST() || d.ForEach != "post_form" || d.Kind != "observation" || d.Result.Status != "observed" || len(d.Steps) != 2 || i != 1 || !seen[s.Input] || s.Parameter != "@parameter" || s.Path != "" || s.Method != "" || s.Body != "" || s.Value != "" || d.Steps[0].Use != "http.get" || d.Steps[0].Path != "@candidate" || s.Input != d.Steps[0].SaveAs || d.Result.ConfirmedWhen != s.SaveAs {
				return errors.New("generic SQL POST requires the fixed two-step observation sequence")
			}
		case "verify.sql_boolean_get":
			if s.FalseHTTPStatus != 0 {
				if s.FalseHTTPStatus != 404 || s.RegionTag != "" || s.ReflectionPrefix != "" {
					return fmt.Errorf("step %d: false_http_status only supports isolated HTTP 404 status comparison", i)
				}
			}
			if s.RegionTag != "" || s.ReflectionPrefix != "" {
				if !regexp.MustCompile(`^[a-z][a-z0-9]{0,31}$`).MatchString(s.RegionTag) {
					return fmt.Errorf("step %d: invalid SQL result-region tag", i)
				}
				if len(s.ReflectionPrefix) > 256 {
					return fmt.Errorf("step %d: SQL reflection prefix exceeds limit", i)
				}
				if s.ReflectionPrefix != "" {
					compiled, err := regexp.Compile(`(?is)\A(?:` + s.ReflectionPrefix + `)`)
					if err != nil || compiled.MatchString("") {
						return fmt.Errorf("step %d: invalid SQL reflection prefix", i)
					}
				}
			}
			if !d.IsBoundedSQLGET() || d.Result.Status != "observed" ||
				len(d.Steps) != 2 || i != 1 || !seen[s.Input] || s.Parameter != "@parameter" || s.Value != "" || s.Path != "" || s.Method != "" || s.Body != "" ||
				d.Steps[0].Use != "http.get" || d.Steps[0].Path != "@candidate" || s.Input != d.Steps[0].SaveAs || d.Result.ConfirmedWhen != s.SaveAs {
				return errors.New("generic SQL GET requires the fixed two-step read-only observation sequence")
			}
		case "verify.sql_error_get":
			// Error-based SQL GET is the same fixed two-step read-only sequence as
			// the boolean variant, but takes none of the region/status options: the
			// only input is one apostrophe appended to @parameter.
			if s.FalseHTTPStatus != 0 || s.RegionTag != "" || s.ReflectionPrefix != "" {
				return fmt.Errorf("step %d: error-based SQL GET takes no region, reflection or status options", i)
			}
			if !d.IsBoundedSQLGET() || d.Result.Status != "observed" ||
				len(d.Steps) != 2 || i != 1 || !seen[s.Input] || s.Parameter != "@parameter" || s.Value != "" || s.Path != "" || s.Method != "" || s.Body != "" ||
				d.Steps[0].Use != "http.get" || d.Steps[0].Path != "@candidate" || s.Input != d.Steps[0].SaveAs || d.Result.ConfirmedWhen != s.SaveAs {
				return errors.New("generic SQL GET requires the fixed two-step read-only observation sequence")
			}
		case "verify.sql_semantic_controls":
			if !seen[s.Input] || !seen[s.Baseline] || !seen[s.ReferenceProof] || !seen[s.TestedProof] || s.Parameter == "" || len(s.Value) == 0 || len(s.Value) > 1024 || s.Input == s.Baseline || s.ReferenceProof == s.TestedProof {
				return fmt.Errorf("step %d: semantic SQL requires four responses, a parameter and a bounded extraction pattern", i)
			}
			if d.Kind != "observation" || d.Result.Status != "observed" || d.Provides != "" || d.VulnerabilityID != "" {
				return errors.New("semantic SQL result can only be an observation")
			}
		case "verify.php_sql_boolean":
			if !seen[s.Input] || !seen[s.Baseline] || !seen[s.ReferenceProof] || !seen[s.TestedProof] || !validSQLProofMarkers(d, s) {
				return fmt.Errorf("step %d: incomplete controlled SQL boolean proof", i)
			}
		case "verify.php_deserialization_canary":
			if !seen[s.Input] || !seen[s.Baseline] || !seen[s.ReferenceProof] || s.Parameter != "data" || s.Value != "VULNORA_WAKEUP_LAB_ONLY" || s.DenyMarker != "VULNORA_SAFE_SCALAR" {
				return fmt.Errorf("step %d: incomplete controlled deserialization proof", i)
			}
		case "verify.php_loose_comparison":
			if !seen[s.Input] || !seen[s.Baseline] || !seen[s.ReferenceProof] || s.Parameter == "" || len(s.Value) < 12 || !strings.HasPrefix(s.Value, "VULNORA_") || s.DenyMarker == "" {
				return fmt.Errorf("step %d: incomplete controlled PHP loose-comparison proof", i)
			}
		case "verify.upload_retrieval":
			if !seen[s.Input] || !seen[s.Baseline] || !seen[s.TestedProof] || len(s.Value) < 12 || !strings.HasPrefix(s.Value, "VULNORA_") {
				return fmt.Errorf("step %d: upload verification requires two GET responses, POST response and marker", i)
			}
		case "verify.identity_marker":
			if !seen[s.Input] || !seen[s.Baseline] || s.Value == "" {
				return fmt.Errorf("step %d: identity proof requires named and anonymous responses plus marker", i)
			}
		case "verify.authorization_policy":
			if !seen[s.Input] || !seen[s.TestedProof] || !seen[s.ReferenceProof] || s.TestedProof == s.ReferenceProof {
				return fmt.Errorf("step %d: authorization verification requires decision and two distinct identity proof steps", i)
			}
		case "response.authorization_decision":
			if !seen[s.Input] || !seen[s.Baseline] || (s.ExpectedAccess != "deny" && s.ExpectedAccess != "allow") || s.Value == "" || s.DenyMarker == "" {
				return fmt.Errorf("step %d: authorization decision requires references, expected_access, protected and denial markers", i)
			}
		case "response.policy_outcome_is":
			if !seen[s.Input] || (s.Value != "allowed" && s.Value != "denied" && s.Value != "inconclusive" && s.Value != "violation_candidate") {
				return fmt.Errorf("step %d: unsupported policy outcome", i)
			}
		case "response.reflection_new", "response.post_reflection_new", "response.compare", "response.auth_transition", "response.auth_context_difference", "response.auth_marker_observed", "response.session_continuity_observed", "response.role_marker_exclusive", "response.policy_violation_observed", "verify.canary":
			if !seen[s.Input] || !seen[s.Baseline] {
				return fmt.Errorf("step %d: missing response references", i)
			}
			if (s.Use == "response.reflection_new" || s.Use == "response.post_reflection_new") && (len(s.Value) < 12 || len(s.Value) > 128) {
				return fmt.Errorf("step %d: invalid reflection marker", i)
			}
			if s.Use == "response.policy_violation_observed" && (s.Value == "" || s.DenyMarker == "") {
				return fmt.Errorf("step %d: protected and deny markers required", i)
			}
			if (s.Use == "verify.canary" || s.Use == "response.auth_marker_observed" || s.Use == "response.session_continuity_observed" || s.Use == "response.role_marker_exclusive") && s.Value == "" {
				return fmt.Errorf("step %d: missing canary marker", i)
			}
		case "php.error_detect", "php.version_disclosed", "php.info_page_detect":
			if !seen[s.Input] {
				return fmt.Errorf("step %d: invalid PHP analysis input", i)
			}
		case "time.wait":
			if s.Seconds < 1 || s.Seconds > 15 {
				return fmt.Errorf("step %d: wait must be 1-15 seconds", i)
			}
		case "response.session_timeout_outcome":
			if !seen[s.Input] || !seen[s.Baseline] || s.Value == "" || s.Seconds < 1 || (s.Mode != "idle" && s.Mode != "absolute") {
				return fmt.Errorf("step %d: invalid timeout assessment", i)
			}
			if s.Mode == "absolute" && (s.TestedProof == "" || !seen[s.TestedProof]) {
				return fmt.Errorf("step %d: absolute assessment requires intermediate activity", i)
			}
		case "response.session_cookie_issued":
			if !seen[s.Input] || s.Value == "" {
				return fmt.Errorf("step %d: session issuance requires response and cookie name", i)
			}
		case "response.session_id_rotated":
			if !seen[s.Input] || !seen[s.Baseline] || s.Value == "" {
				return fmt.Errorf("step %d: rotation requires two responses and a cookie name", i)
			}
		case "response.session_reuse_denied":
			if !seen[s.Input] || !seen[s.Baseline] || !seen[s.TestedProof] || s.Value == "" {
				return fmt.Errorf("step %d: reuse requires before, logout, after and marker", i)
			}
		case "response.session_invalidation_observed":
			if !seen[s.Input] || !seen[s.Baseline] || s.Value == "" {
				return fmt.Errorf("step %d: invalidation requires before and after responses and marker", i)
			}
		case "response.auth_challenge":
			if !seen[s.Input] {
				return fmt.Errorf("step %d: missing auth challenge response", i)
			}
		case "response.cookie_secure", "response.cookie_httponly":
			if !seen[s.Input] || s.Value == "" {
				return fmt.Errorf("step %d: missing cookie name", i)
			}
		case "response.header_exists":
			if !seen[s.Input] || s.Header == "" || strings.ContainsAny(s.Header, "\r\n") {
				return fmt.Errorf("step %d: missing/invalid header", i)
			}
		case "response.content_type_is":
			if !seen[s.Input] || s.Value == "" {
				return fmt.Errorf("step %d: missing media type", i)
			}
		case "response.body_regex", "response.header_regex":
			if !seen[s.Input] {
				return fmt.Errorf("step %d: missing input response", i)
			}
			if _, err := responseops.CompilePattern(s.Value); err != nil {
				return fmt.Errorf("step %d: invalid regex: %v", i, err)
			}
			if s.Use == "response.header_regex" && (s.Header == "" || strings.ContainsAny(s.Header, "\r\n")) {
				return fmt.Errorf("step %d: header_regex needs a header", i)
			}
		case "response.body_contains_any", "response.body_contains_all":
			if !seen[s.Input] || len(responseops.SplitWords(s.Value)) == 0 || len(responseops.SplitWords(s.Value)) > 32 {
				return fmt.Errorf("step %d: value must list 1-32 words separated by ||", i)
			}
		case "response.status_in":
			if !seen[s.Input] {
				return fmt.Errorf("step %d: missing input response", i)
			}
			if _, err := responseops.ParseStatusList(s.Value); err != nil {
				return fmt.Errorf("step %d: %v", i, err)
			}
		case "response.status_is":
			if !seen[s.Input] || s.Status < 100 || s.Status > 599 {
				return fmt.Errorf("step %d: invalid HTTP status check", i)
			}
		default:
			if !seen[s.Input] || s.Value == "" {
				return fmt.Errorf("step %d: invalid prior input or match value", i)
			}
			if s.Use == "response.header_contains" && s.Header == "" {
				return fmt.Errorf("step %d: missing header", i)
			}
		}
		seen[s.SaveAs] = true
	}
	for _, cap := range []string{d.Requires, d.Provides} {
		if cap != "" && !regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,63}$`).MatchString(cap) {
			return errors.New("invalid capability identifier")
		}
	}
	// A response difference alone must never assert a confirmed vulnerability.
	if d.Result.Status == "confirmed" {
		for _, step := range d.Steps {
			if step.SaveAs == d.Result.ConfirmedWhen && (step.Use == "response.reflection_new" || step.Use == "response.post_reflection_new" || step.Use == "response.reflection_context_observed") {
				return errors.New("reflection alone cannot confirm a vulnerability")
			}
		}
		for _, step := range d.Steps {
			if step.SaveAs == d.Result.ConfirmedWhen && (step.Use == "response.session_timeout_outcome" || step.Use == "time.wait") {
				return errors.New("timeout observation cannot directly confirm a vulnerability")
			}
		}
		for _, step := range d.Steps {
			if step.SaveAs == d.Result.ConfirmedWhen && (step.Use == "response.auth_context_difference" || step.Use == "response.auth_transition" || step.Use == "response.auth_marker_observed" || step.Use == "response.session_continuity_observed" || step.Use == "response.role_marker_exclusive" || step.Use == "response.policy_violation_observed" || step.Use == "response.policy_outcome_is" || step.Use == "response.session_invalidation_observed" || step.Use == "response.session_cookie_issued" || step.Use == "response.session_id_rotated" || step.Use == "response.session_reuse_denied") {
				return errors.New("authentication response transitions cannot independently confirm a vulnerability")
			}
		}
	}
	if d.Result.Status == "confirmed" && strings.HasPrefix(d.VulnerabilityID, "auth.") {
		isVerified := false
		for _, step := range d.Steps {
			if step.SaveAs == d.Result.ConfirmedWhen && step.Use == "verify.authorization_policy" {
				isVerified = true
			}
		}
		if !isVerified {
			return errors.New("authorization confirmation requires verify.authorization_policy")
		}
	}
	if d.Provides != "" {
		// Identity-marker evidence is explicitly insufficient to grant a reusable
		// authorization capability. A future independent identity verifier may
		// introduce a separate, higher-assurance capability contract.
		if strings.HasPrefix(d.VulnerabilityID, "auth.") {
			return errors.New("authorization marker proofs cannot grant verified capabilities")
		}
		if d.Result.Status != "confirmed" {
			return errors.New("provides requires a confirmed result")
		}
		verified := false
		for _, step := range d.Steps {
			if strings.HasPrefix(step.Use, "verify.") && step.SaveAs == d.Result.ConfirmedWhen {
				verified = true
			}
		}
		if !verified {
			return errors.New("provides requires a verification operation as confirmed_when")
		}
	}
	for i, step := range d.Steps {
		if step.Use != "response.post_reflection_new" {
			continue
		}
		approved := false
		for _, earlier := range d.Steps[:i] {
			if earlier.Use == "http.request" && earlier.Method == "POST" && earlier.SaveAs == step.Input && step.Value != "" {
				if strings.Contains(earlier.Body, step.Value) {
					approved = true
				}
				if earlier.BodyInput != "" {
					for _, mutation := range d.Steps[:i] {
						if mutation.Use == "http.form_field_replace" && mutation.SaveAs == earlier.BodyInput && mutation.Value == step.Value {
							approved = true
						}
					}
				}
			}
		}
		if !approved {
			return errors.New("POST reflection requires matching explicit POST body marker")
		}
	}
	if d.ForEach == "get_parameter" {
		// Exception for the fixed, read-only SQLite verification workflow on
		// discovered local test inputs. It never accepts arbitrary SQL values.
		approvedSQL := d.ID == "mapped-approved-sql-boolean" && controlledSQL && d.Kind == "vulnerability" && d.Result.Status == "confirmed"
		if !approvedSQL && (d.Kind != "observation" || d.Result.Status != "observed") {
			return errors.New("get_parameter workflows must be diagnostic observations unless using the fixed approved SQL lab verifier")
		}
		usesCandidate, usesParameter, usesProbe := false, false, false
		for _, step := range d.Steps {
			if step.Path == "@candidate" {
				usesCandidate = true
			}
			if step.Parameter == "@parameter" {
				usesParameter = true
			}
			if step.Value == "@probe_marker" {
				usesProbe = true
			}
			if step.Use == "http.request" && step.Method == "POST" {
				return errors.New("get_parameter does not submit POST requests")
			}
		}
		if !usesCandidate || (!approvedSQL && !d.IsBoundedSQLGET() && (!usesParameter || !usesProbe)) {
			return errors.New("get_parameter workflow requires approved candidate, parameter and marker bindings")
		}
		if approvedSQL {
			for _, step := range d.Steps {
				if step.Use == "http.parameter_replace" && !regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_]{0,31}$`).MatchString(step.Parameter) {
					return errors.New("approved SQL requires a bounded identifier parameter")
				}
				if step.Use == "http.get" && step.Path != "" && step.Path != "@candidate" {
					return errors.New("approved SQL cannot hard-code alternate URL")
				}
				if step.Use == "http.request" {
					return errors.New("approved SQL uses GET only")
				}
			}
		}
	}
	if d.ForEach == "post_form" {
		if !d.IsBoundedSQLPOST() || d.Provides != "" || d.Requires != "" || d.VulnerabilityID != "" || d.Kind != "observation" || d.Result.Status != "observed" {
			return errors.New("POST form workflows restricted to controlled generic SQL observation")
		}
	}
	// Endpoint predicates are exact, scoped paths from declarative definitions.
	// They never expand authorization; they only reduce GET candidate selection.
	for _, policy := range []string{d.CandidatePaths, d.ExcludeCandidatePaths} {
		if policy == "" {
			continue
		}
		if (d.ForEach != "get_parameter" && d.ForEach != "file_parameter") || len(policy) > 1024 {
			return errors.New("candidate path policy requires get_parameter or file_parameter and at most 1024 bytes")
		}
		seenPaths := map[string]bool{}
		for _, candidate := range strings.Split(policy, ",") {
			path := strings.TrimSpace(candidate)
			if len(path) > 256 || !strings.HasPrefix(path, "/") || strings.ContainsAny(path, "?#\\% \t\r\n") || strings.Contains(path, "..") || strings.Contains(path, "//") || seenPaths[path] {
				return errors.New("candidate paths must be distinct, absolute, non-encoded URL paths")
			}
			seenPaths[path] = true
		}
	}
	if d.CandidateParameters != "" {
		if d.ForEach != "get_parameter" {
			return errors.New("candidate_parameters requires get_parameter")
		}
		if len(d.CandidateParameters) > 512 {
			return errors.New("candidate_parameters exceeds maximum length")
		}
		seenParams := map[string]bool{}
		for _, candidate := range strings.Split(d.CandidateParameters, ",") {
			name := strings.TrimSpace(candidate)
			if !regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]{0,63}$`).MatchString(name) || seenParams[strings.ToLower(name)] {
				return errors.New("candidate_parameters must be distinct simple parameter names")
			}
			seenParams[strings.ToLower(name)] = true
		}
	}
	if d.ContextRequiredParameters != "" {
		if d.ForEach != "get_parameter" {
			return errors.New("context_required_parameters requires get_parameter")
		}
		if len(d.ContextRequiredParameters) > 512 {
			return errors.New("context_required_parameters exceeds maximum length")
		}
		seenContext := map[string]bool{}
		for _, parameter := range strings.Split(d.ContextRequiredParameters, ",") {
			name := strings.TrimSpace(parameter)
			if !regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]{0,63}$`).MatchString(name) || seenContext[strings.ToLower(name)] {
				return errors.New("context_required_parameters must be distinct simple parameter names")
			}
			seenContext[strings.ToLower(name)] = true
		}
	}
	if d.ForEach != "" && d.ForEach != "file_parameter" && d.ForEach != "get_parameter" && d.ForEach != "post_form" && d.ForEach != "form_surface" && d.ForEach != "session_evidence" {
		return errors.New("unsupported for_each mode")
	}
	if IsExpression(d.Result.ConfirmedWhen) {
		if _, err := parseCondition(d.Result.ConfirmedWhen); err != nil {
			return err
		}
		uses := map[string]string{}
		for _, st := range d.Steps {
			uses[st.SaveAs] = st.Use
		}
		for _, name := range ConditionNames(d.Result.ConfirmedWhen) {
			if !seen[name] {
				return fmt.Errorf("result.confirmed_when references unknown step %q", name)
			}
			if !expressionMatcher[uses[name]] {
				return fmt.Errorf("result.confirmed_when expressions may only combine generic matchers; %q uses %s", name, uses[name])
			}
		}
		if len(PositiveConditionNames(d.Result.ConfirmedWhen)) == 0 {
			return errors.New("result.confirmed_when needs at least one positive (non-negated) term per expression")
		}
	} else if !seen[d.Result.ConfirmedWhen] {
		return errors.New("result.confirmed_when must reference a saved step")
	}
	if d.Result.Status != "potential" && d.Result.Status != "confirmed" && !(d.Kind == "observation" && d.Result.Status == "observed") && !(d.Kind == "chain" && d.Result.Status == "verified") {
		return errors.New("invalid result.status for workflow kind")
	}
	return nil
}
func unsafePath(path string) bool {
	return strings.HasPrefix(path, "//") || strings.ContainsAny(path, "\\?#") || strings.Contains(path, "..") || strings.Contains(path, ":")
}

// Bindings represent approved inputs provided by the scanner, never by a workflow.
type Bindings struct{ Candidate, Parameter, Canary, Marker, Probe string }

func Execute(ctx context.Context, d Definition, reg Registry, fetch Fetch) (*Finding, error) {
	return ExecuteBound(ctx, d, reg, fetch, Bindings{})
}

func ExecuteBound(ctx context.Context, d Definition, reg Registry, fetch Fetch, b Bindings) (*Finding, error) {
	if err := d.Validate(reg); err != nil {
		return nil, err
	}
	values := map[string]any{}
	evidenceRecords := []EvidenceRecord{}
	targetURL := ""
	for _, original := range d.Steps {
		s := original
		if s.Path == "@candidate" {
			s.Path = b.Candidate
		}
		if s.Parameter == "@parameter" {
			s.Parameter = b.Parameter
		}
		if s.Value == "@fi_canary" {
			s.Value = b.Canary
		}
		if s.Value == "@traversal_canary" {
			// Only construct a two-level parent reference from the scanner-validated
			// benign canary basename. Workflows cannot supply arbitrary paths.
			if b.Canary != "" {
				s.Value = "../../" + b.Canary
			}
		}
		if s.Value == "@fi_marker" {
			s.Value = b.Marker
		}
		if s.Value == "@probe_marker" {
			s.Value = b.Probe
		}
		if s.Path == "" && (s.Use == "http.get" || s.Use == "http.request") && s.Input == "" {
			return nil, errors.New("unbound candidate")
		}
		if (s.Use == "http.parameter_replace" || s.Use == "verify.canary") && s.Value == "" {
			return nil, errors.New("missing configured canary")
		}
		// A missing fixture runtime dependency is not a negative security test.
		// In particular, a PHP build without pdo_sqlite returns a fixed 503
		// prerequisite marker for all four bounded SQL comparison requests.
		// Keep the preceding verified file-read stage but do not misclassify
		// this unexecuted SQL stage as an independently blocked weakness.
		if d.Kind == "chain" && s.Use == "verify.php_sql_boolean" {
			prerequisiteUnavailable := false
			for _, key := range []string{s.Input, s.Baseline, s.ReferenceProof, s.TestedProof} {
				response, ok := values[key].(contract.Response)
				if ok && response.Status == 503 && strings.Contains(response.Body, "LAB_REQUIREMENT_MISSING: pdo_sqlite") {
					prerequisiteUnavailable = true
				}
			}
			if prerequisiteUnavailable {
				stageOne := "not_assessed"
				for _, result := range values {
					if token, ok := result.(contract.ChainToken); ok && token.Verified {
						stageOne = "verified"
					}
				}
				return &Finding{Kind: "chain", ID: d.ID, Name: d.Name,
					Severity: "info", Status: "inconclusive", URL: "http://127.0.0.1:8080/chain/",
					Evidence: "sql_fixture_runtime_prerequisite_missing",
					StageOne: stageOne, StageTwo: "not_assessed", Description: d.Description,
					EvidenceRecords: append(evidenceRecords, EvidenceRecord{Operation: s.Use, Observation: "lab SQL fixture runtime dependency unavailable; no SQL exploitability conclusion"})}, nil
			}
		}
		v, err := reg[s.Use](s, values, fetch, ctx)
		if err != nil {
			return nil, fmt.Errorf("step %q: %w", s.SaveAs, err)
		}
		values[s.SaveAs] = v
		if token, yes := v.(contract.ChainToken); yes {
			evidenceRecords = append(evidenceRecords, EvidenceRecord{Operation: s.Use, Observation: map[bool]string{true: "controlled private token extracted; value redacted", false: "file-read prerequisite not verified"}[token.Verified], InputStep: s.Input, BaselineStep: s.Baseline})
			if !token.Verified && d.Kind == "chain" {
				return &Finding{Kind: "chain", ID: d.ID, Name: d.Name, Severity: "info", Status: "blocked", URL: "http://127.0.0.1:8080/chain/", Evidence: "file_read_not_verified", StageOne: "not_verified", StageTwo: "not_assessed", Description: d.Description, EvidenceRecords: evidenceRecords}, nil
			}
		}
		if _, yes := v.(string); yes && s.Use == "http.chain_token_bind" {
			evidenceRecords = append(evidenceRecords, EvidenceRecord{Operation: s.Use, Observation: "verified file-read token bound in memory to SQL fixture; value redacted"})
		}
		if proof, yes := v.(contract.ChainProof); yes {
			outcome := "blocked"
			if proof.Verified {
				outcome = "verified"
			}
			evidenceRecords = append(evidenceRecords, EvidenceRecord{Operation: s.Use, Observation: map[bool]string{true: "both independent weakness proofs verified with data handoff", false: "second-stage SQL proof not verified"}[proof.Verified], InputStep: s.Input, BaselineStep: s.Baseline})
			return &Finding{Kind: "chain", ID: d.ID, Name: d.Name, Severity: "info", Status: outcome, URL: "http://127.0.0.1:8080/chain/", Evidence: proof.Reason, StageOne: "verified", StageTwo: map[bool]string{true: "verified", false: "not_verified"}[proof.StageTwoVerified], Description: d.Description, EvidenceRecords: evidenceRecords}, nil
		}
		if s.Use == "http.multipart_encode" {
			evidenceRecords = append(evidenceRecords, EvidenceRecord{Operation: s.Use, Observation: "approved harmless text file prepared; payload redacted"})
		}
		if s.Use == "auth.form_login" {
			evidenceRecords = append(evidenceRecords, EvidenceRecord{Operation: s.Use, Observation: "approved form credentials submitted through isolated session; secrets redacted"})
		}
		if s.Use == "auth.dvwa_security_low" {
			evidenceRecords = append(evidenceRecords, EvidenceRecord{Operation: s.Use, Observation: "approved security form submitted and fresh authenticated page confirmed Low; tokens redacted"})
		}
		if s.Use == "http.form_get_url" {
			evidenceRecords = append(evidenceRecords, EvidenceRecord{Operation: s.Use, Observation: "unique approved GET form action and submit control selected; values redacted"})
		}
		if s.Use == "auth.verify_session" {
			if receipt, ok := values[s.Input].(authops.LoginReceipt); ok {
				if base, err := url.Parse(receipt.RootURL); err == nil {
					if rel, err := url.Parse(s.Path); err == nil {
						targetURL = base.ResolveReference(rel).String()
					}
				}
			}
			evidenceRecords = append(evidenceRecords, EvidenceRecord{Operation: s.Use, Observation: "application marker and session continuity evaluated; values redacted"})
		}
		if s.Use == "http.form_extract" {
			evidenceRecords = append(evidenceRecords, EvidenceRecord{Operation: s.Use, Observation: "approved HTML form state extracted; field values redacted"})
		}
		if s.Use == "http.form_refresh" {
			evidenceRecords = append(evidenceRecords, EvidenceRecord{Operation: s.Use, Observation: "one approved CSRF-rejected POST triggered a scoped form GET; token value redacted"})
		}
		if s.Use == "http.form_action" {
			evidenceRecords = append(evidenceRecords, EvidenceRecord{Operation: s.Use, Observation: "approved same-origin POST action resolved; no form submitted"})
		}
		if s.Use == "http.form_field_replace" {
			evidenceRecords = append(evidenceRecords, EvidenceRecord{Operation: s.Use, Observation: "one approved form field replaced; field values redacted"})
		}
		// Evidence is derived from operation outcomes, never arbitrary response bodies.
		if proof, yes := v.(contract.SemanticSQLProof); yes {
			evidenceRecords = append(evidenceRecords, EvidenceRecord{Operation: s.Use, Observation: map[bool]string{true: "semantic boolean relationship observed", false: "semantic controls inconclusive"}[proof.Observed], SemanticCounts: proof.Counts, SemanticDigests: proof.Digests, SemanticRelationshipVerified: proof.Observed, InputStep: s.Input, BaselineStep: s.Baseline})
		}
		if matched, ok := v.(bool); ok && matched {
			record := EvidenceRecord{Operation: s.Use, Observation: "condition satisfied"}
			if s.Use == "advisory.upstream_affected" {
				record.Observation = "upstream affected PHP version range matched; runtime prerequisites and vendor backports unverified"
			}
			if s.Use == "response.reflection_context_observed" {
				if probe, ok := values[s.Input].(contract.Response); ok {
					record.ReflectionContext = responseops.ContextForMarker(probe.Body, s.Value)
					if strings.Contains(strings.ToLower(probe.Headers.Get("Content-Type")), "text/plain") {
						record.ReflectionContext = "plain_text"
					}
				}
			}
			// Record bounded, body-free proof metadata only for comparisons
			// and controlled verification; never persist headers or cookies.
			if s.Use == "verify.identity_marker" {
				// Struct-valued identity proof evidence is captured separately below.
			}
			if s.Use == "verify.authorization_policy" {
				if decision, ok := values[s.Input].(contract.PolicyDecision); ok {
					record.PolicyOutcome = decision.Outcome
					record.ExpectedAccess = decision.ExpectedAccess
					record.ResourceURL = decision.ResourceURL
					record.TestedContext = decision.LowerContext
					record.ReferenceContext = decision.AuthorizedContext
					record.HTTPStatus = decision.LowerStatus
					record.BaselineStatus = decision.AuthorizedStatus
					record.BodySHA256 = decision.LowerBodySHA256
					record.BaselineBodySHA256 = decision.AuthorizedBodySHA256
					record.InputStep = s.Input
					record.TestedProofStep = s.TestedProof
					record.ReferenceProofStep = s.ReferenceProof
				}
			}
			if s.Use == "response.policy_outcome_is" {
				if decision, ok := values[s.Input].(contract.PolicyDecision); ok {
					record.PolicyOutcome = decision.Outcome
					record.ExpectedAccess = decision.ExpectedAccess
					record.ResourceURL = decision.ResourceURL
					record.TestedContext = decision.LowerContext
					record.ReferenceContext = decision.AuthorizedContext
					record.HTTPStatus = decision.LowerStatus
					record.BaselineStatus = decision.AuthorizedStatus
					record.BodySHA256 = decision.LowerBodySHA256
					record.BaselineBodySHA256 = decision.AuthorizedBodySHA256
					record.InputStep = s.Input
				}
			}
			if s.Use == "response.reflection_new" || s.Use == "response.post_reflection_new" || s.Use == "response.compare" || s.Use == "response.auth_transition" || s.Use == "response.auth_context_difference" || s.Use == "response.auth_marker_observed" || s.Use == "response.session_continuity_observed" || s.Use == "response.policy_violation_observed" || s.Use == "response.session_invalidation_observed" || s.Use == "verify.canary" || s.Use == "verify.upload_retrieval" || s.Use == "verify.php_loose_comparison" || s.Use == "verify.php_deserialization_canary" || s.Use == "verify.php_sql_boolean" || s.Use == "verify.browser_xss_execution" || s.Use == "verify.command_injection_lab" {
				record.InputStep = s.Input
				record.BaselineStep = s.Baseline
				if r, ok := values[s.Input].(Response); ok {
					record.HTTPStatus = r.Status
					record.RequestMethod = r.Method
					record.BodySHA256 = digestBody(r.Body)
				}
				if r, ok := values[s.Baseline].(Response); ok {
					record.BaselineStatus = r.Status
					record.BaselineBodySHA256 = digestBody(r.Body)
				}
			}
			evidenceRecords = append(evidenceRecords, record)
		}
		if decision, ok := v.(contract.TimeoutDecision); ok {
			evidenceRecords = append(evidenceRecords, EvidenceRecord{Operation: s.Use, Observation: "policy outcome evaluated", TimeoutOutcome: decision.Outcome, TimeoutReason: decision.Reason, TimeoutMode: decision.Mode, PolicySeconds: decision.PolicySeconds, ElapsedSeconds: decision.ElapsedSeconds, IntermediateStatus: decision.IntermediateStatus, IntermediateElapsedSeconds: decision.IntermediateElapsedSeconds, HTTPStatus: decision.AfterStatus, BaselineStatus: decision.BeforeStatus, ResourceURL: decision.ResourceURL, InputStep: s.Input, BaselineStep: s.Baseline})
		}
		if proof, ok := v.(contract.IdentityProof); ok && proof.Verified {
			evidenceRecords = append(evidenceRecords, EvidenceRecord{
				Operation: s.Use, Observation: "application-defined marker exclusive to named context",
				HTTPStatus: proof.Status, BaselineStatus: proof.AnonymousStatus,
				BodySHA256: proof.ResponseSHA256, BaselineBodySHA256: proof.AnonymousSHA256,
				IdentityContext: proof.Context, IdentityEndpoint: proof.Endpoint, IdentityVerified: true, IdentityAssurance: proof.Assurance,
				InputStep: s.Input, BaselineStep: s.Baseline,
			})
		}
		if r, ok := v.(Response); ok {
			targetURL = r.URL
		}
	}
	outcome, ok := values[d.Result.ConfirmedWhen].(bool)
	if IsExpression(d.Result.ConfirmedWhen) {
		outcome, ok = EvaluateCondition(d.Result.ConfirmedWhen, values)
	}
	if proof, yes := values[d.Result.ConfirmedWhen].(contract.SemanticSQLProof); yes {
		outcome, ok = proof.Observed, true
	}
	if decision, isDecision := values[d.Result.ConfirmedWhen].(contract.TimeoutDecision); isDecision {
		if d.Kind != "observation" {
			return nil, errors.New("timeout decision cannot directly create a vulnerability")
		}
		outcome, ok = decision.Outcome != "", true
	}
	if !ok || !outcome {
		return nil, nil
	}
	severity := d.Severity
	if severity == "" {
		severity = "info"
	}
	evidence := "Workflow matched: " + d.Result.ConfirmedWhen
	if len(d.Steps) == 1 && d.Steps[0].Use == "advisory.upstream_affected" {
		evidence = "Advisory " + d.Steps[0].Value + ": version in upstream affected range; exposure potential, exploitation not verified"
	}
	if d.ForEach == "get_parameter" && d.Kind == "observation" && !d.IsBoundedSQLGET() {
		evidence = fmt.Sprintf("Controlled GET marker newly reflected for parameter %q; not proof of XSS", b.Parameter)
	}
	if d.IsBoundedSQLPOST() {
		evidence = fmt.Sprintf("Repeatable POST boolean differential observed on parameter %q; SQL injection not independently confirmed", b.Parameter)
	}
	if d.IsBoundedSQLGET() {
		evidence = fmt.Sprintf("Repeatable GET boolean differential observed on parameter %q with independent baseline/true/false controls; SQL injection not independently confirmed", b.Parameter)
	}
	if d.VulnerabilityID == "php.sql_boolean_injection" && d.ForEach == "get_parameter" {
		evidence = fmt.Sprintf("Read-only SQL true/false differential verified for approved GET parameter %q with known-row and missing-row controls", b.Parameter)
	}
	if d.ID == "generic-path-traversal" {
		evidence = fmt.Sprintf("Lab-owned canary returned for relative path prefixes on GET parameter %q; arbitrary path traversal not independently confirmed", b.Parameter)
	} else if d.ForEach == "file_parameter" {
		evidence = fmt.Sprintf("Controlled canary matched for GET parameter %q; marker absent from baseline", b.Parameter)
	}
	resultStatus := d.Result.Status
	if d.Kind == "observation" {
		resultStatus = "observed"
	}
	if d.Kind == "observation" {
		for _, step := range d.Steps {
			if step.Use == "auth.dvwa_security_low" {
				if u, err := url.Parse(targetURL); err == nil {
					u.RawQuery = ""
					u.Fragment = ""
					targetURL = u.String()
				}
			}
		}
	}
	if d.VulnerabilityID == "php.controlled_command_injection" {
		if parsed, err := url.Parse(targetURL); err == nil {
			query := parsed.Query()
			if query.Has("input") {
				query.Set("input", "[REDACTED]")
				parsed.RawQuery = query.Encode()
				targetURL = parsed.String()
			}
		}
	}
	finding := &Finding{Kind: d.Kind, VulnerabilityID: d.VulnerabilityID, ID: d.ID, Name: d.Name, Severity: severity, Status: resultStatus, URL: targetURL, Parameter: b.Parameter, Evidence: evidence, Description: d.Description, Remediation: d.Remediation, EvidenceRecords: evidenceRecords}
	finding.CWE, finding.OWASP, finding.Area = d.CWE, d.OWASP, d.Area
	for _, ref := range strings.Split(d.References, ",") {
		if ref = strings.TrimSpace(ref); ref != "" {
			finding.References = append(finding.References, ref)
		}
	}
	// Preserve the existing confirmed status for backward compatibility, but
	// explicitly scope what that status does and does not establish.
	if resultStatus == "confirmed" && strings.HasPrefix(d.VulnerabilityID, "auth.") {
		for _, step := range d.Steps {
			if step.SaveAs != d.Result.ConfirmedWhen || step.Use != "verify.authorization_policy" {
				continue
			}
			decision, decisionOK := values[step.Input].(contract.PolicyDecision)
			tested, testedOK := values[step.TestedProof].(contract.IdentityProof)
			reference, referenceOK := values[step.ReferenceProof].(contract.IdentityProof)
			if !decisionOK || !testedOK || !referenceOK ||
				!tested.Verified || !reference.Verified ||
				tested.Assurance != "application_marker_only" || reference.Assurance != "application_marker_only" {
				return nil, errors.New("authorization conclusion lacks supported identity assurance")
			}
			finding.Verification = &VerificationScope{
				Scope: "configured_policy", IdentityAssurance: "application_marker_only",
				ProductionIdentityVerified: false, PolicyOutcome: decision.Outcome,
				ExpectedAccess: decision.ExpectedAccess, ResourceURL: decision.ResourceURL,
				TestedContext: decision.LowerContext, ReferenceContext: decision.AuthorizedContext,
				IdentityEndpoints: []string{tested.Endpoint, reference.Endpoint},
				ProofSteps:        []string{step.TestedProof, step.ReferenceProof, step.Input},
			}
		}
		if finding.Verification == nil {
			return nil, errors.New("authorization conclusion missing verification provenance")
		}
	}
	if d.Requires != "" {
		finding.Requires = []string{d.Requires}
	}
	// A capability is only granted after an explicitly confirmed verification workflow.
	if d.Provides != "" && d.Result.Status == "confirmed" {
		finding.Provides = []string{d.Provides}
	}
	return finding, nil
}
func digestBody(body string) string {
	digest := sha256.Sum256([]byte(body))
	return hex.EncodeToString(digest[:])
}

// Load discovers supported workflow definitions recursively so category folders
// participate in default scans without an explicit per-file registration step.
// Every definition is validated before any are returned; invalid or duplicate
// definitions fail closed rather than silently dropping an assessment.
func Load(dir string, reg Registry) ([]Definition, error) {
	if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	defs := []Definition{}
	ids := map[string]string{}
	err := filepath.WalkDir(dir, func(path string, e os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if e.IsDir() {
			return nil
		}
		// A symlinked directory would otherwise be silently skipped by WalkDir,
		// leaving installed workflows out of automatic-first assessment. Reject
		// it explicitly, just as we reject symlinked definition files.
		if e.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("%s: symlinked catalog entry is not permitted", path)
		}
		// Only regular files may be interpreted as workflow definitions.
		// In particular, reading a FIFO here can block the scan indefinitely.
		ext := strings.ToLower(filepath.Ext(e.Name()))
		if ext != ".yaml" && ext != ".yml" && ext != ".json" {
			return nil
		}
		if !e.Type().IsRegular() {
			return fmt.Errorf("%s: workflow definition must be a regular file", path)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var d Definition
		if ext == ".json" {
			err = jsoninput.Unmarshal(b, &d)
		} else {
			err = parseYAML(b, &d)
		}
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if err = d.Validate(reg); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if previous, exists := ids[d.ID]; exists {
			return fmt.Errorf("duplicate workflow id %s (%s and %s)", d.ID, previous, path)
		}
		ids[d.ID] = path
		defs = append(defs, d)
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(defs, func(i, j int) bool { return defs[i].ID < defs[j].ID })
	return OrderDependencies(defs)
}

// parseYAML supports simple key:value fields and nested steps/result only.
// It rejects unsupported syntax rather than interpreting arbitrary YAML features.
func parseYAML(b []byte, d *Definition) error {
	section := ""
	step := -1
	for n, line := range strings.Split(string(b), "\n") {
		if strings.TrimSpace(line) == "" || strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		trimmed := strings.TrimSpace(line)
		if strings.ContainsRune(trimmed, '\t') {
			return fmt.Errorf("line %d: tabs not supported", n+1)
		}
		if indent == 0 && strings.HasSuffix(trimmed, ":") {
			section = strings.TrimSuffix(trimmed, ":")
			if section != "steps" && section != "result" {
				return fmt.Errorf("line %d: unsupported section", n+1)
			}
			continue
		}
		if section == "steps" && indent == 2 && strings.HasPrefix(trimmed, "- ") {
			d.Steps = append(d.Steps, Step{})
			step = len(d.Steps) - 1
			trimmed = strings.TrimPrefix(trimmed, "- ")
		} else if indent == 0 {
			section = ""
		}
		parts := strings.SplitN(trimmed, ":", 2)
		if len(parts) != 2 {
			return fmt.Errorf("line %d: expected key: value", n+1)
		}
		key := strings.TrimSpace(parts[0])
		rawVal := strings.TrimSpace(parts[1])
		// A value wrapped in matching quotes may contain regex brackets and
		// braces; unquoted flow-style YAML ([a, b] / {k: v}) stays rejected.
		quoted := len(rawVal) >= 2 && (rawVal[0] == '"' || rawVal[0] == '\'') && rawVal[len(rawVal)-1] == rawVal[0]
		val := strings.Trim(rawVal, "\"'")
		if quoted {
			val = rawVal[1 : len(rawVal)-1]
		}
		if !quoted && strings.ContainsAny(val, "{}[]") {
			return fmt.Errorf("line %d: unsupported YAML construct (quote values that contain brackets)", n+1)
		}
		switch section {
		case "steps":
			if step < 0 || indent < 2 {
				return fmt.Errorf("line %d: malformed step", n+1)
			}
			s := &d.Steps[step]
			switch key {
			case "use":
				s.Use = val
			case "save_as":
				s.SaveAs = val
			case "path":
				s.Path = val
			case "input":
				s.Input = val
			case "header":
				s.Header = val
			case "value":
				s.Value = val
			case "parameter":
				s.Parameter = val
			case "region_tag":
				s.RegionTag = val
			case "reflection_prefix":
				s.ReflectionPrefix = val
			case "false_http_status":
				if _, err := fmt.Sscanf(val, "%d", &s.FalseHTTPStatus); err != nil {
					return fmt.Errorf("line %d: invalid false_http_status", n+1)
				}
			case "baseline":
				s.Baseline = val
			case "deny_marker":
				s.DenyMarker = val
			case "expected_access":
				s.ExpectedAccess = val
			case "tested_proof":
				s.TestedProof = val
			case "reference_proof":
				s.ReferenceProof = val
			case "method":
				s.Method = val
			case "body":
				s.Body = val
			case "body_input":
				s.BodyInput = val
			case "auth_context":
				s.AuthContext = val
			case "seconds":
				_, err := fmt.Sscanf(val, "%d", &s.Seconds)
				if err != nil {
					return fmt.Errorf("line %d: invalid seconds", n+1)
				}
			case "mode":
				s.Mode = val
			case "status":
				_, err := fmt.Sscanf(val, "%d", &s.Status)
				if err != nil {
					return fmt.Errorf("line %d: invalid status", n+1)
				}
			default:
				return fmt.Errorf("line %d: unsupported step field %s", n+1, key)
			}
		case "result":
			if indent != 2 {
				return fmt.Errorf("line %d: invalid result indentation", n+1)
			}
			switch key {
			case "confirmed_when":
				d.Result.ConfirmedWhen = val
			case "status":
				d.Result.Status = val
			default:
				return fmt.Errorf("line %d: unsupported result field %s", n+1, key)
			}
		default:
			if indent != 0 {
				return fmt.Errorf("line %d: invalid indentation", n+1)
			}
			switch key {
			case "id":
				d.ID = val
			case "vulnerability_id":
				d.VulnerabilityID = val
			case "kind":
				d.Kind = val
			case "for_each":
				d.ForEach = val
			case "candidate_parameters":
				d.CandidateParameters = val
			case "candidate_paths":
				d.CandidatePaths = val
			case "exclude_candidate_paths":
				d.ExcludeCandidatePaths = val
			case "context_required_parameters":
				d.ContextRequiredParameters = val
			case "name":
				d.Name = val
			case "severity":
				d.Severity = val
			case "description":
				d.Description = val
			case "remediation":
				d.Remediation = val
			case "requires":
				d.Requires = val
			case "provides":
				d.Provides = val
			case "cwe":
				d.CWE = val
			case "owasp":
				d.OWASP = val
			case "area":
				d.Area = val
			case "references":
				d.References = val
			case "tags":
				d.Tags = val
			default:
				return fmt.Errorf("line %d: unsupported top-level field %s", n+1, key)
			}
		}
	}
	return nil
}

// portableSQLControl permits only the approved discovered-input SQL workflow
// to vary its numeric laboratory controls and parameter name. Arbitrary SQL,
// string literals and stacked statements remain prohibited.
func portableSQLControl(d Definition, s Step) bool {
	if d.ID != "mapped-approved-sql-boolean" || d.ForEach != "get_parameter" {
		return false
	}
	identifier := regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_]{0,31}$`)
	simple := regexp.MustCompile(`^[0-9]{1,8}$`)
	compound := regexp.MustCompile(`^[0-9]{1,8} AND 1=[12]$`)
	return identifier.MatchString(s.Parameter) && (simple.MatchString(s.Value) || compound.MatchString(s.Value))
}

func validSQLProofMarkers(d Definition, s Step) bool {
	if s.Parameter == "item" && s.Value == "VULNORA_SQL_ROW_LAB" && s.DenyMarker == "VULNORA_SQL_NO_ROW" {
		return true
	}
	if d.ID != "mapped-approved-sql-boolean" || d.ForEach != "get_parameter" {
		return false
	}
	identifier := regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_]{0,31}$`)
	marker := regexp.MustCompile(`^VULNORA_[A-Z0-9_]{3,72}$`)
	return identifier.MatchString(s.Parameter) && marker.MatchString(s.Value) && marker.MatchString(s.DenyMarker) && s.Value != s.DenyMarker
}
