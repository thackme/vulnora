package scanner

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/thackme/vulnora/internal/advisory"
	"github.com/thackme/vulnora/internal/assessment"
	"github.com/thackme/vulnora/internal/operations/advisoryops"
	"github.com/thackme/vulnora/internal/operations/contract"
	"github.com/thackme/vulnora/internal/r3application"
	"github.com/thackme/vulnora/internal/r6sqlite"
	"github.com/thackme/vulnora/internal/r8authorization"
	"github.com/thackme/vulnora/internal/r8lifecycle"
	"github.com/thackme/vulnora/internal/workflow"
	"html"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type Rule struct {
	VulnerabilityID string `json:"vulnerability_id,omitempty"`
	ID              string `json:"id"`
	Name            string `json:"name"`
	Severity        string `json:"severity"`
	Path            string `json:"path"`
	Header          string `json:"header,omitempty"`
	Contains        string `json:"contains"`
	Description     string `json:"description"`
	Remediation     string `json:"remediation"`
}
type Finding struct {
	StageOne             string                      `json:"stage_one,omitempty"`
	StageTwo             string                      `json:"stage_two,omitempty"`
	VulnerabilityID      string                      `json:"vulnerability_id,omitempty"`
	Kind                 string                      `json:"kind,omitempty"`
	DetectedBy           []string                    `json:"detected_by,omitempty"`
	Requires             []string                    `json:"requires,omitempty"`
	Provides             []string                    `json:"provides,omitempty"`
	EvidenceRecords      []workflow.EvidenceRecord   `json:"evidence_records,omitempty"`
	Verification         *workflow.VerificationScope `json:"verification,omitempty"`
	RuleID               string                      `json:"rule_id"`
	Parameter            string                      `json:"parameter,omitempty"`
	Name                 string                      `json:"name"`
	Severity             string                      `json:"severity"`
	Status               string                      `json:"status"`
	URL                  string                      `json:"url"`
	Evidence             string                      `json:"evidence"`
	VerifiedEffect       string                      `json:"verified_effect,omitempty"`
	ExploitabilityStatus string                      `json:"exploitability_status,omitempty"`
	CWE                  string                      `json:"cwe,omitempty"`
	CWEName              string                      `json:"cwe_name,omitempty"`
	OWASP                string                      `json:"owasp,omitempty"`
	MappingBasis         string                      `json:"mapping_basis,omitempty"`
	TaxonomyNotAssignedReason string                 `json:"taxonomy_not_assigned_reason,omitempty"`
	CVSS                 *assessment.CVSSRating      `json:"cvss,omitempty"`
	CVSSNotScoredReason  string                      `json:"cvss_not_scored_reason,omitempty"`
	Description          string                      `json:"description"`
	Remediation          string                      `json:"remediation"`
	Area                 string                      `json:"area,omitempty"`
	References           []string                    `json:"references,omitempty"`
}

// FormControl is a value-free representation of a discovered HTML control.
// Raw input values, including hidden CSRF tokens, are deliberately omitted.
type FormControl struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	Role     string `json:"role"`
	Required bool   `json:"required,omitempty"`
	Disabled bool   `json:"disabled,omitempty"`
}
type Form struct {
	ID              string        `json:"form_id,omitempty"`
	Page            string        `json:"page"`
	Action          string        `json:"action"`
	Method          string        `json:"method"`
	Fields          []string      `json:"fields"`
	Enctype         string        `json:"enctype,omitempty"`
	Controls        []FormControl `json:"controls,omitempty"`
	safeSubmitName  string
	safeSubmitValue string
}
type Endpoint struct {
	URL        string   `json:"url"`
	Parameters []string `json:"parameters"`
}
type Technology struct {
	Name       string `json:"name"`
	Evidence   string `json:"evidence"`
	Confidence string `json:"confidence"`
}

// CookieObservation is pure discovery: a cookie NAME seen in a Set-Cookie
// header during the crawl, with which security attributes were present. The
// cookie value is never recorded. This is observation, not assessment — it
// makes no claim about whether a missing attribute is a vulnerability.
type CookieObservation struct {
	Name        string `json:"name"`
	HTTPOnly    bool   `json:"httponly"`
	Secure      bool   `json:"secure"`
	SameSite    bool   `json:"samesite"`
	SessionLike bool   `json:"session_like"`
}
type Stats struct {
	PagesCrawled        int `json:"pages_crawled"`
	RequestsTotal       int `json:"requests_total"`
	RuleRequests        int `json:"rule_requests"`
	Errors              int `json:"errors"`
	AuthRedirects       int `json:"auth_redirects"`
	ActiveRequests      int `json:"active_requests"`
	AuthenticationPosts int `json:"authentication_posts"`
	PrerequisitePosts   int `json:"prerequisite_posts"`
	SQLControlGets      int `json:"sql_control_gets"`
	SQLControlPosts     int `json:"sql_control_posts"`
	FIRequests          int `json:"file_inclusion_requests"`
	WorkflowRequests    int `json:"workflow_requests"`
	WorkflowHTTPGets    int `json:"workflow_http_gets"`
	WorkflowsSkipped    int `json:"workflows_skipped"`
	WorkflowsExecuted   int `json:"workflows_executed"`
}
type ParameterAssessment struct {
	Workflow               string                      `json:"workflow"`
	Method                 string                      `json:"method"`
	URL                    string                      `json:"url"`
	Parameter              string                      `json:"parameter"`
	Outcome                string                      `json:"outcome"`
	Reason                 string                      `json:"reason,omitempty"`
	Evidence               *contract.SQLGETDiagnostics `json:"evidence,omitempty"`
	FormContextLimitations []string                    `json:"form_context_limitations,omitempty"`
	ConfiguredFormFields   []string                    `json:"configured_form_fields,omitempty"`
	BaselineMarkerMatched  bool                        `json:"baseline_marker_matched,omitempty"`
}
type WorkflowSkip struct {
	ID     string `json:"id"`
	Reason string `json:"reason"`
}
type CoverageEntry struct {
	Category                string `json:"category,omitempty"`
	ApplicabilityConfidence string `json:"applicability_confidence,omitempty"`
	ApplicabilityReason     string `json:"applicability_reason,omitempty"`
	WorkflowID              string `json:"workflow_id"`
	Mode                    string `json:"mode"`
	Outcome                 string `json:"outcome"`
	Reason                  string `json:"reason,omitempty"`
}
type ParameterCoverageEntry struct {
	WorkflowID string `json:"workflow_id"`
	Method     string `json:"method"`
	URL        string `json:"url,omitempty"`
	Parameter  string `json:"parameter,omitempty"`
	Outcome    string `json:"outcome"`
	Reason     string `json:"reason,omitempty"`
}

// BindingDiagnostic records the outcome of an explicitly configured input
// without exposing any probe payload or sensitive parameter value.
type BindingDiagnostic struct {
	WorkflowID string `json:"workflow_id"`
	PathSuffix string `json:"path_suffix"`
	Method     string `json:"method"`
	Parameter  string `json:"parameter"`
	Outcome    string `json:"outcome"`
	Reason     string `json:"reason,omitempty"`
}
type ProfileSummary struct {
	BindingDiagnostics []BindingDiagnostic      `json:"binding_diagnostics,omitempty"`
	ParameterCoverage  []ParameterCoverageEntry `json:"parameter_coverage,omitempty"`
	ID                 string                   `json:"id"`
	Name               string                   `json:"name"`
	Coverage           []CoverageEntry          `json:"coverage"`
	CoverageSummary    *CoverageSummary         `json:"coverage_summary,omitempty"`
}

// CoverageSummary counts assessment coverage states, never conflating observations
// with confirmed vulnerabilities or treating no_match as a clean security bill.
type CoverageSummary struct {
	Total          int `json:"total"`
	Confirmed      int `json:"confirmed"`
	Observed       int `json:"observed"`
	Potential      int `json:"potential"`
	NoMatch        int `json:"no_match"`
	NotApplicable  int `json:"not_applicable"`
	NotAssessed    int `json:"not_assessed"`
	Inconclusive   int `json:"inconclusive"`
	VerifiedChains int `json:"verified_chains"`
	Other          int `json:"other"`
}

func SummarizeCoverage(entries []CoverageEntry) *CoverageSummary {
	result := &CoverageSummary{Total: len(entries)}
	for _, entry := range entries {
		switch entry.Outcome {
		case "confirmed":
			result.Confirmed++
		case "observed":
			result.Observed++
		case "potential":
			result.Potential++
		case "no_match":
			result.NoMatch++
		case "not_applicable":
			result.NotApplicable++
		case "not_assessed":
			result.NotAssessed++
		case "inconclusive":
			result.Inconclusive++
		case "verified":
			result.VerifiedChains++
		default:
			result.Other++
		}
	}
	return result
}

// SessionVerificationDiagnostic contains metadata-only authentication checks.
// It never includes cookie values, response bodies, or protected markers.
type SessionVerificationDiagnostic struct {
	AuthHTTPStatus         int    `json:"authenticated_http_status"`
	AnonymousHTTPStatus    int    `json:"anonymous_http_status"`
	AuthRequestOK          bool   `json:"authenticated_request_ok"`
	AnonymousRequestOK     bool   `json:"anonymous_request_ok"`
	AuthMarkerPresent      bool   `json:"authenticated_marker_present"`
	AnonymousMarkerPresent bool   `json:"anonymous_marker_present"`
	AuthPathMatches        bool   `json:"authenticated_path_matches"`
	AnonymousPathMatches   bool   `json:"anonymous_path_matches"`
	AuthBodyReadOK         bool   `json:"authenticated_body_read_ok"`
	AnonymousBodyReadOK    bool   `json:"anonymous_body_read_ok"`
	AuthErrorKind          string `json:"authenticated_error_kind,omitempty"`
	AnonymousErrorKind     string `json:"anonymous_error_kind,omitempty"`
}

type Report struct {
	Profile               *ProfileSummary                 `json:"profile,omitempty"`
	Target                string                          `json:"target"`
	Timestamp             string                          `json:"timestamp"`
	Status                string                          `json:"status"`
	Checked               []string                        `json:"checked_urls"`
	RuleChecked           []string                        `json:"rule_checked_urls"`
	DiscoveryOnly         bool                            `json:"discovery_only,omitempty"`
	Endpoints             []Endpoint                      `json:"endpoints"`
	Forms                 []Form                          `json:"forms"`
	Technologies          []Technology                    `json:"technologies"`
	CookiesObserved       []CookieObservation             `json:"cookies_observed,omitempty"`
	AdvisoryAssessments   []advisory.Assessment           `json:"advisory_assessments,omitempty"`
	DeploymentAssessments []advisory.DeploymentAssessment `json:"deployment_assessments,omitempty"`
	AdvisoryCatalog       *advisory.CatalogSnapshot       `json:"advisory_catalog,omitempty"`
	RuntimeEvidence       []RuntimeEvidence               `json:"php_runtime_evidence,omitempty"`
	PHPVersionEvidence    VersionEvidence                 `json:"php_version_evidence"`
	Stats                 Stats                           `json:"stats"`
	ParameterAssessments  []ParameterAssessment           `json:"parameter_assessments,omitempty"`
	SkippedWorkflows      []WorkflowSkip                  `json:"skipped_workflows,omitempty"`
	WorkflowOutcomes      []WorkflowOutcome               `json:"workflow_outcomes,omitempty"`
	VerifiedCapabilities  []assessment.Capability         `json:"verified_capabilities,omitempty"`
	CapabilityLinks       []CapabilityLink                `json:"capability_links,omitempty"`
	Findings              []Finding                       `json:"findings"`
	Observations          []Finding                       `json:"observations,omitempty"`
	ChainAssessments      []Finding                       `json:"chain_assessments,omitempty"`
	AssessmentResults     []AssessmentResult              `json:"assessment_results,omitempty"`
	Errors                []string                        `json:"errors,omitempty"`
	Scope                 string                          `json:"scope"`
	AuthStatus            string                          `json:"auth_status"`
	SessionVerification   *SessionVerificationDiagnostic  `json:"session_verification,omitempty"`
	MutillidaeSecurity    *MutillidaeSecurityDiagnostic   `json:"mutillidae_security,omitempty"`
	CGIPrerequisite       *CGIPrerequisiteEvidence        `json:"cgi_prerequisite,omitempty"`
	R2NativeLab           *R2NativeLabEvidence            `json:"r2_native_lab,omitempty"`
	R6SQLLab              *R6SQLLabEvidence               `json:"r6_sql_lab,omitempty"`
	R7TraversalLab        *R7TraversalLabEvidence         `json:"r7_traversal_lab,omitempty"`
}

// DiscoveryFilter is an opt-in applicability rule for discovered GET parameters.
// Empty paths match any in-scope discovered endpoint. Never authorizes POST.
type DiscoveryFilter struct {
	PathSuffix string
	Parameter  string
	Category   string
	Confidence string
	Reason     string
}

// CGIPrerequisiteEvidence records only status and classification; never CGI response contents.
type CGIPrerequisiteEvidence struct {
	URL        string `json:"url"`
	HTTPStatus int    `json:"http_status,omitempty"`
	Outcome    string `json:"outcome"`
	Reason     string `json:"reason"`
	Requests   int    `json:"requests"`
}

// Scan limit defaults. All three limits are user overridable and accept an
// explicit opt-in to unlimited. Removing the active-request ceiling also
// requires Active, AuthorizeLab and path scope (Config.UnlimitedActive).
const (
	// DefaultMaxPages is used when Config.MaxPages is zero.
	DefaultMaxPages = 10
	// UnlimitedPages disables the crawl page limit (CLI: -max-pages 0).
	UnlimitedPages = -1
	// DefaultMaxActiveRequests is used when Config.MaxActiveRequests is zero.
	DefaultMaxActiveRequests = 20
	// MaxActiveRequestsCap is the highest numeric active-request ceiling.
	// Values above DefaultMaxActiveRequests additionally require -active,
	// -authorize-lab, -scope path and a finite -max-requests.
	MaxActiveRequestsCap = 90
	// UnlimitedActiveBudget is the internal budget used when
	// Config.UnlimitedActive is set (CLI: -max-active-requests 0). It is
	// large enough never to be reached yet leaves room for budget arithmetic.
	UnlimitedActiveBudget = 1 << 30
)

type Config struct {
	CGIURL                  string // separately approved exact in-scope CGI route
	R2ProgressURL           string // explicitly approved exact loopback-only R2 fixture
	R3ControlFile           string // exact loopback multipart POST approval and markers
	R4ControlFile           string // exact loopback POST form and non-secret marker approvals, opt-in
	Target                  string
	RulesDir                string
	WorkflowsDir            string
	LabDir                  string // optional installed PHP fixture directory, default repository lab/
	R6LegacyProof           bool // explicit CLI compatibility proof; avoid duplicated R6 workflow
	RequireWorkflows        bool                       // set only for explicitly supplied -workflows CLI flag
	WorkflowDefinitions     []workflow.Definition      // prevalidated definitions selected by a local profile
	DiscoveryFilters        map[string]DiscoveryFilter // optional per-workflow discovery policy
	WorkflowIDs             []string                   // explicit allowlist of workflow IDs, never auto-select other workflows
	Timeout                 time.Duration
	MaxPages                int    // crawl page limit; zero selects DefaultMaxPages, UnlimitedPages (-1) disables
	MaxRequests             int    // hard HTTP request ceiling; zero disables
	UnlimitedActive         bool   // operator-confirmed: no active-request ceiling (requires Active, AuthorizeLab, path scope)
	MaxActiveRequests       int    // hard shared active-request ceiling (default 20, max 90 on explicitly authorized private IPv4 HTTP labs)
	AdvisoriesFile          string // opt-in local advisory JSON; offline correlation after crawl
	DeploymentIdentity      *advisory.DeploymentIdentity
	DeploymentTarget        string
	SQLFormValuesFile       string // local JSON with environment-variable-backed GET form inputs
	MaxBytes                int64
	Scope                   string // host or path
	Cookie                  string // supplied by user, never written to reports
	SessionCookieEnv        string // environment variable containing complete HTTP Cookie header
	MutillidaeUserEnv       string // explicit credential env name, never recorded
	MutillidaePasswordEnv   string // explicit credential env name, never recorded
	MutillidaeSecurityLevel string // optional explicitly approved lab setting: 0 or 5
	SessionVerifyURL        string // protected in-scope URL, optional with SessionVerifyMarker
	SessionVerifyMarker     string // non-secret exact marker required at protected URL
	AuthContextsFile        string // JSON map of named contexts to environment-variable references
	Active                  bool   // enables bounded active probes and explicitly declared workflow POST requests
	AuthorizeLab            bool   // explicitly approve first-class private DVWA workflow
	DisableAutoProbes       bool   // only suppresses built-in automatic reflection/FI probes, not opted-in workflows
	FICanary                string // optional relative harmless canary file, with -active
	FIMarker                string // expected unique marker content
	DiscoveryOnly           bool   // pure reconnaissance: crawl and populate endpoints/forms/technologies only; run no detection modules, probes, workflows or advisory correlation, and produce no findings
}

func LoadRules(dir string) ([]Rule, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var rules []Rule
	seen := map[string]bool{}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(strings.ToLower(entry.Name()), ".json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			return nil, err
		}
		var rule Rule
		if err := json.Unmarshal(data, &rule); err != nil {
			return nil, fmt.Errorf("%s: %w", entry.Name(), err)
		}
		if rule.ID == "" || rule.Name == "" || rule.Contains == "" || (rule.Header == "" && rule.Path == "") {
			return nil, fmt.Errorf("%s: missing required rule fields", entry.Name())
		}
		if seen[rule.ID] {
			return nil, fmt.Errorf("duplicate rule id: %s", rule.ID)
		}
		if rule.Path == "" {
			rule.Path = "/"
		}
		u, err := url.Parse(rule.Path)
		if err != nil || !strings.HasPrefix(rule.Path, "/") || strings.HasPrefix(rule.Path, "//") || u.IsAbs() || u.Host != "" || u.RawQuery != "" || u.Fragment != "" || strings.Contains(rule.Path, "\\") {
			return nil, fmt.Errorf("%s: path must be a clean origin-relative path", entry.Name())
		}
		if rule.Severity == "" {
			rule.Severity = "info"
		}
		seen[rule.ID] = true
		rules = append(rules, rule)
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID })
	return rules, nil
}

func Run(ctx context.Context, cfg Config) (Report, error) {
	// Discovery-only is pure reconnaissance. Neutralise every assessment input
	// up front so no detection path can run: no active probes, no workflows, no
	// advisory correlation and no deployment identity. The crawl still fills
	// endpoints, forms and technologies below.
	if cfg.DiscoveryOnly {
		cfg.Active = false
		cfg.AuthorizeLab = false
		cfg.WorkflowDefinitions = nil
		cfg.WorkflowIDs = nil
		cfg.WorkflowsDir = ""
		cfg.RequireWorkflows = false
		cfg.AdvisoriesFile = ""
		cfg.DeploymentIdentity = nil
		cfg.FICanary = ""
		cfg.FIMarker = ""
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 5 * time.Second
	}
	switch {
	case cfg.MaxPages == 0:
		cfg.MaxPages = DefaultMaxPages
	case cfg.MaxPages < UnlimitedPages:
		return Report{}, errors.New("-max-pages cannot be negative (use 0 for unlimited)")
	}
	if cfg.MaxRequests < 0 {
		return Report{}, errors.New("-max-requests cannot be negative")
	}
	if cfg.UnlimitedActive {
		// Explicit operator opt-in to no active ceiling. It still needs the
		// same approvals as any raised budget.
		if !cfg.Active || !cfg.AuthorizeLab || cfg.Scope != "path" {
			return Report{}, errors.New("unlimited active requests (-max-active-requests 0) requires -active -authorize-lab -scope path")
		}
		cfg.MaxActiveRequests = UnlimitedActiveBudget
	}
	if cfg.MaxActiveRequests == 0 {
		cfg.MaxActiveRequests = DefaultMaxActiveRequests
	}
	if !cfg.UnlimitedActive && (cfg.MaxActiveRequests < 1 || cfg.MaxActiveRequests > MaxActiveRequestsCap) {
		return Report{}, fmt.Errorf("-max-active-requests must be between 1 and %d, or 0 for unlimited with -active -authorize-lab -scope path", MaxActiveRequestsCap)
	}
	// Operator-selected higher budgets are available for authorized targets,
	// including public domain names. Keep finite total budgets, active opt-in,
	// and path scope; don't silently rewrite user-selected limits.
	if !cfg.UnlimitedActive && cfg.MaxActiveRequests > DefaultMaxActiveRequests {
		if !cfg.Active || !cfg.AuthorizeLab || cfg.Scope != "path" || cfg.MaxRequests == 0 {
			return Report{}, errors.New("-max-active-requests above 20 requires -active -authorize-lab -scope path and finite -max-requests")
		}
		if cfg.MaxActiveRequests > cfg.MaxRequests {
			return Report{}, errors.New("-max-active-requests cannot exceed finite -max-requests")
		}
	}

	sqlForms, formConfigErr := loadSQLFormValues(cfg.SQLFormValuesFile)
	if formConfigErr != nil {
		return Report{}, formConfigErr
	}
	var advisoryDB advisory.Database
	if cfg.DeploymentIdentity != nil {
		if cfg.AdvisoriesFile == "" {
			return Report{}, errors.New("deployment assessment requires an advisory catalog")
		}
		if cfg.DeploymentTarget == "" || cfg.DeploymentTarget != cfg.Target {
			return Report{}, errors.New("deployment identity must be explicitly bound to the exact scan target")
		}
		if err := advisory.ValidateDeploymentIdentity(*cfg.DeploymentIdentity); err != nil {
			return Report{}, fmt.Errorf("invalid deployment identity: %w", err)
		}
	} else if cfg.DeploymentTarget != "" {
		return Report{}, errors.New("deployment target supplied without deployment identity")
	}
	if cfg.AdvisoriesFile != "" {
		var advisoryErr error
		advisoryDB, advisoryErr = advisory.Load(cfg.AdvisoriesFile)
		if advisoryErr != nil {
			return Report{}, fmt.Errorf("advisory database: %w", advisoryErr)
		}
	}
	// In the exact, explicitly authorized owned loopback fixture, supply the
	// bundled benign canary automatically to installed file workflows.
	// Other targets still require explicit canary configuration.
	cfg = withOwnedLabFileCanary(cfg, "lab")
	if cfg.FIMarker != "" && cfg.FICanary == "" {
		return Report{}, errors.New("-fi-marker requires -fi-canary")
	}
	if cfg.FICanary != "" {
		if !cfg.Active || !validCanary(cfg.FICanary) || len(cfg.FIMarker) < 12 || len(cfg.FIMarker) > 128 {
			return Report{}, errors.New("file inclusion check requires -active, a safe relative -fi-canary, and 12-128 character -fi-marker")
		}
	}
	if cfg.MaxBytes <= 0 {
		cfg.MaxBytes = 512 * 1024
	}
	target, err := url.Parse(cfg.Target)
	if err != nil || target == nil || (target.Scheme != "http" && target.Scheme != "https") || target.Host == "" || target.User != nil {
		return Report{}, errors.New("target must be a valid http(s) URL without credentials")
	}
	target.Fragment = ""
	if target.Path == "" {
		target.Path = "/"
	}
	target = normalizeURL(target)
	if stateChangingQuery(target.String()) {
		return Report{}, errors.New("operator target contains state-changing action")
	}
	var rules []Rule
	// Discovery-only runs no rule-based checks, so the rules directory is not
	// required or consulted.
	if !cfg.DiscoveryOnly {
		rules, err = LoadRules(cfg.RulesDir)
		if err != nil {
			return Report{}, err
		}
	}
	reg := workflow.DefaultRegistry()
	var defs []workflow.Definition
	if cfg.WorkflowDefinitions != nil {
		defs = cfg.WorkflowDefinitions
	} else if cfg.WorkflowsDir != "" {
		defs, err = workflow.Load(cfg.WorkflowsDir, reg)
		if err != nil {
			return Report{}, err
		}
		if cfg.RequireWorkflows && len(defs) == 0 {
			return Report{}, fmt.Errorf("no workflow definitions found in %q (check -workflows path)", cfg.WorkflowsDir)
		}
	}
	if len(cfg.WorkflowIDs) != 0 {
		defs, err = SelectWorkflowIDs(defs, cfg.WorkflowIDs)
		if err != nil {
			return Report{}, err
		}
	}
	// Private-network DVWA is permitted only for the strictly validated
	// first-class 14-step DVWA observation and explicit approval.
	privateDVWA := cfg.AuthorizeLab && cfg.Active && cfg.Scope == "path" && target.Scheme == "http" && target.EscapedPath() == "/dvwa/" && func() bool {
		ip := net.ParseIP(target.Hostname())
		return ip != nil && ip.To4() != nil && (ip.IsPrivate() || ip.IsLoopback())
	}()
	for _, def := range defs {
		if len(def.Steps) == 1 && def.Steps[0].Use == "advisory.upstream_affected" {
			// Advisory workflows run once after all technology fingerprints exist.
			continue
		}
		hasPrivateOps := false
		for _, step := range def.Steps {
			if step.Use == "auth.dvwa_security_low" {
				hasPrivateOps = true
			}
		}
		if hasPrivateOps && (!privateDVWA || len(defs) != 1) {
			return Report{}, errors.New("first-class DVWA workflow requires -authorize-lab -active -scope path and a single private IPv4 /dvwa/ target")
		}
		for _, step := range def.Steps {
			if step.Use == "auth.form_login" || step.Use == "auth.verify_session" || step.Use == "auth.dvwa_security_low" {
				if !cfg.Active || (target.Hostname() != "127.0.0.1" && !hasPrivateOps) {
					return Report{}, errors.New("first-class authentication operations require -active and approved loopback or private DVWA lab")
				}
			}
		}
	}
	root := &url.URL{Scheme: target.Scheme, Host: target.Host, Path: "/"}
	if cfg.Scope == "" {
		cfg.Scope = "host"
	}
	if cfg.Scope != "host" && cfg.Scope != "path" {
		return Report{}, errors.New("scope must be host or path")
	}
	// Path scope is a directory boundary: /dvwa/ includes /dvwa/a.php but not /dvwa2.
	pathPrefix := target.EscapedPath()
	if !strings.HasSuffix(pathPrefix, "/") {
		if strings.HasSuffix(strings.ToLower(pathPrefix), ".php") {
			pathPrefix = strings.TrimSuffix(pathPrefix, filepath.Base(pathPrefix))
		} else {
			pathPrefix += "/"
		}
	}
	inScope := func(u *url.URL) bool {
		if !sameOrigin(u, root) {
			return false
		}
		return cfg.Scope == "host" || u.EscapedPath() == target.EscapedPath() || strings.HasPrefix(u.EscapedPath(), pathPrefix)
	}
	namedContexts, ctxErr := loadNamedContexts(cfg.AuthContextsFile)
	if ctxErr != nil {
		return Report{}, ctxErr
	}
	for _, def := range defs {
		for _, step := range def.Steps {
			if step.Use == "http.request" && step.AuthContext != "" && step.AuthContext != "anonymous" && step.AuthContext != "configured" && step.AuthContext != "workflow_session" {
				if _, found := namedContexts[step.AuthContext]; !found {
					return Report{}, fmt.Errorf("workflow %s requires undefined auth context %q", def.ID, step.AuthContext)
				}
			}
		}
	}
	// CGI execution must be separately authorized, scoped and bounded. A normal
	// /mutillidae/ path scan can never access /php-cgi/ through this option.
	var cgiTarget *url.URL
	if cfg.CGIURL != "" {
		cgiTarget, err = url.Parse(cfg.CGIURL)
		if err != nil || cgiTarget.Scheme != "http" || cgiTarget.Host == "" || cgiTarget.User != nil || cgiTarget.RawQuery != "" || cgiTarget.Fragment != "" || cgiTarget.Path != "/php-cgi/php-cgi.exe" || !inScope(cgiTarget) {
			return Report{}, errors.New("-cgi-check-url must be an exact in-scope HTTP /php-cgi/php-cgi.exe URL")
		}
		ip := net.ParseIP(cgiTarget.Hostname())
		if ip == nil || ip.To4() == nil || (!ip.IsPrivate() && !ip.IsLoopback()) || !cfg.Active || !cfg.AuthorizeLab || cfg.MaxRequests < 1 {
			return Report{}, errors.New("CGI prerequisite requires -active -authorize-lab, finite request budget and private IPv4 target")
		}
	}
	// R2 is an exact loopback-only fixture: never submit multipart to a discovered
	// form, shared server, external host, or production PHP installation.
	var r2ProgressTarget *url.URL
	if cfg.R2ProgressURL != "" {
		r2ProgressTarget, err = url.Parse(cfg.R2ProgressURL)
		if err != nil || r2ProgressTarget.Scheme != "http" || r2ProgressTarget.Host == "" || r2ProgressTarget.User != nil || r2ProgressTarget.RawQuery != "" || r2ProgressTarget.Fragment != "" || r2ProgressTarget.Path != "/r2-session-progress.php" || !inScope(r2ProgressTarget) || !cfg.Active || !cfg.AuthorizeLab || cfg.MaxRequests < 1 {
			return Report{}, errors.New("R2 progress requires exact in-scope loopback fixture, -active -authorize-lab and finite -max-requests")
		}
		ip := net.ParseIP(r2ProgressTarget.Hostname())
		if ip == nil || !ip.IsLoopback() || r2ProgressTarget.Host != target.Host || target.EscapedPath() != "/r2-session-progress.php" {
			return Report{}, errors.New("R2 progress requires target URL to be the same exact loopback fixture")
		}
	}
	// External session values are never passed via a persisted workflow definition.
	if cfg.SessionCookieEnv != "" {
		if cfg.Cookie != "" {
			return Report{}, errors.New("-cookie and -session-cookie-env are mutually exclusive")
		}
		if !sessionEnvName.MatchString(cfg.SessionCookieEnv) {
			return Report{}, errors.New("invalid session cookie environment variable name")
		}
		cfg.Cookie = os.Getenv(cfg.SessionCookieEnv)
		if cfg.Cookie == "" {
			return Report{}, errors.New("session cookie environment variable is not set")
		}
	}
	if (cfg.MutillidaeUserEnv == "") != (cfg.MutillidaePasswordEnv == "") {
		return Report{}, errors.New("Mutillidae login requires both credential environment variable names")
	}
	credentialLogin := cfg.MutillidaeUserEnv != ""
	genericLogin := credentialLogin && target.EscapedPath() != "/mutillidae/"
	if cfg.MutillidaeSecurityLevel != "" {
		if (cfg.MutillidaeSecurityLevel != "0" && cfg.MutillidaeSecurityLevel != "5") || !credentialLogin {
			return Report{}, errors.New("-mutillidae-security-level requires credential login and supports only private lab level 0 or 5")
		}
		if cfg.MaxRequests == 0 || cfg.MaxRequests < 8 {
			return Report{}, errors.New("Mutillidae security initialization requires an explicit HTTP request budget of at least eight")
		}
	}
	if credentialLogin {
		// A discovery-only (passive) scan performs no assessment, so it is not
		// required to carry -active -authorize-lab, but it still logs in only to
		// an approved path scan on HTTPS or private IPv4 HTTP. Assessment scans
		// keep the full active-authorization requirement.
		authorizedOrigin := cfg.Scope == "path" && genericCredentialOrigin(target)
		if cfg.DiscoveryOnly {
			if !authorizedOrigin {
				return Report{}, errors.New("credential login requires approved path scan on HTTPS or private IPv4 HTTP")
			}
		} else if !cfg.Active || !cfg.AuthorizeLab || !authorizedOrigin {
			return Report{}, errors.New("credential login requires approved path scan on HTTPS or private IPv4 HTTP")
		}
		if genericLogin && cfg.MutillidaeSecurityLevel != "" {
			return Report{}, errors.New("Mutillidae security-level setting cannot be used with a generic application")
		}
		if cfg.Cookie != "" || cfg.SessionCookieEnv != "" || cfg.MaxRequests < 4 {
			return Report{}, errors.New("credential login requires a finite budget of at least four requests and no supplied cookie")
		}
		if !sessionEnvName.MatchString(cfg.MutillidaeUserEnv) || !sessionEnvName.MatchString(cfg.MutillidaePasswordEnv) || cfg.MutillidaeUserEnv == cfg.MutillidaePasswordEnv {
			return Report{}, errors.New("invalid Mutillidae credential environment variable names")
		}
		if os.Getenv(cfg.MutillidaeUserEnv) == "" || os.Getenv(cfg.MutillidaePasswordEnv) == "" {
			return Report{}, errors.New("Mutillidae credentials are not configured")
		}
	}
	if err := validateSessionCookie(cfg.Cookie); err != nil {
		return Report{}, err
	}
	if (cfg.SessionVerifyURL == "") != (cfg.SessionVerifyMarker == "") {
		return Report{}, errors.New("session verification requires both URL and non-secret marker")
	}
	if cfg.SessionVerifyMarker != "" && (len(cfg.SessionVerifyMarker) < 4 || len(cfg.SessionVerifyMarker) > 128) {
		return Report{}, errors.New("session verification marker must contain 4-128 characters")
	}
	var sessionVerifyTarget *url.URL
	if cfg.SessionVerifyURL != "" {
		if cfg.Cookie == "" {
			return Report{}, errors.New("session verification requires a configured cookie")
		}
		sessionVerifyTarget, err = url.Parse(cfg.SessionVerifyURL)
		if err != nil || sessionVerifyTarget == nil || sessionVerifyTarget.User != nil || sessionVerifyTarget.RawQuery != "" || sessionVerifyTarget.Fragment != "" || !inScope(sessionVerifyTarget) {
			return Report{}, errors.New("session verification URL must be an in-scope URL without credentials, query or fragment")
		}
	}
	// Reject malformed cookie values rather than allowing header injection.
	if strings.ContainsAny(cfg.Cookie, "\r\n") {
		return Report{}, errors.New("cookie contains invalid newline")
	}
	report := Report{Target: target.String(), Timestamp: time.Now().UTC().Format(time.RFC3339), Status: "completed", Scope: cfg.Scope, AuthStatus: "not-configured", Checked: []string{}, RuleChecked: []string{}, Findings: []Finding{}, Forms: []Form{}, Endpoints: []Endpoint{}, Technologies: []Technology{}, DiscoveryOnly: cfg.DiscoveryOnly}
	budgetExhausted := false
	client := &http.Client{Timeout: cfg.Timeout, Transport: countingTransport{base: http.DefaultTransport, count: &report.Stats.RequestsTotal, max: cfg.MaxRequests, exhausted: &budgetExhausted}, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if !inScope(req.URL) || stateChangingQuery(req.URL.String()) {
			return http.ErrUseLastResponse
		}
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		return nil
	}}

	if credentialLogin {
		if genericLogin {
			cookie, loginErr := genericCredentialLogin(ctx, target, client, os.Getenv(cfg.MutillidaeUserEnv), os.Getenv(cfg.MutillidaePasswordEnv))
			if loginErr != nil {return Report{}, loginErr}
			cfg.Cookie = cookie
			report.AuthStatus = "authenticated_verified_with_credentials"
			report.Stats.AuthenticationPosts++
			report.Stats.ActiveRequests++
		} else {
			cookie, security, loginErr := mutillidaeCredentialLogin(ctx, target.String(), client, os.Getenv(cfg.MutillidaeUserEnv), os.Getenv(cfg.MutillidaePasswordEnv), cfg.MutillidaeSecurityLevel)
			if loginErr != nil {return Report{}, loginErr}
			cfg.Cookie = cookie
			report.AuthStatus = "authenticated_verified_with_credentials"
			report.MutillidaeSecurity = security
			report.Stats.AuthenticationPosts++
			report.Stats.ActiveRequests += security.Toggles
			report.Stats.PrerequisitePosts += security.Toggles
		}
	}

	// Establish cookie-dependent access before classifying an externally supplied session.
	// The negative control is the same page without cookies; it does not submit forms.
	if sessionVerifyTarget != nil {
		type verificationResult struct {
			status       int
			body         string
			requestOK    bool
			pathMatches  bool
			finalInScope bool
			bodyReadOK   bool
			errorKind    string
		}
		verify := func(withCookie bool) verificationResult {
			req, e := http.NewRequestWithContext(ctx, http.MethodGet, sessionVerifyTarget.String(), nil)
			if e != nil {
				return verificationResult{errorKind: "request_creation"}
			}
			req.Header.Set("User-Agent", "vulnora/0.68 (authorized security assessment)")
			if withCookie {
				req.Header.Set("Cookie", cfg.Cookie)
			}
			res, e := client.Do(req)
			if e != nil {
				return verificationResult{errorKind: "request_failed"}
			}
			defer res.Body.Close()
			result := verificationResult{status: res.StatusCode, requestOK: true,
				pathMatches:  inScope(res.Request.URL) && res.Request.URL.Path == sessionVerifyTarget.Path,
				finalInScope: inScope(res.Request.URL)}
			if !result.finalInScope {
				result.errorKind = "response_out_of_scope"
				return result
			}
			data, e := io.ReadAll(io.LimitReader(res.Body, cfg.MaxBytes))
			if e != nil {
				result.errorKind = "response_read_failed"
				return result
			}
			result.bodyReadOK = true
			result.body = string(data)
			return result
		}
		auth := verify(true)
		anon := verify(false)
		authMarker := auth.bodyReadOK && strings.Contains(auth.body, cfg.SessionVerifyMarker)
		anonMarker := anon.bodyReadOK && strings.Contains(anon.body, cfg.SessionVerifyMarker)
		// Require BOTH requests to succeed. A failed anonymous control is not proof
		// that the marker is inaccessible without authentication.
		// A protected resource may correctly deny anonymous access with 401/403.
		// Still require both HTTP transactions to complete, the same in-scope
		// verification path, readable bodies, and cookie-dependent marker proof.
		anonStatusAcceptable := (anon.status >= 200 && anon.status < 300) ||
			anon.status == http.StatusUnauthorized || anon.status == http.StatusForbidden
		verified := auth.requestOK && anon.requestOK &&
			auth.pathMatches && auth.finalInScope && anon.finalInScope &&
			auth.bodyReadOK && anon.bodyReadOK &&
			auth.status >= 200 && auth.status < 300 && anonStatusAcceptable &&
			authMarker && !anonMarker
		diagnostic := &SessionVerificationDiagnostic{
			AuthHTTPStatus: auth.status, AnonymousHTTPStatus: anon.status,
			AuthRequestOK: auth.requestOK, AnonymousRequestOK: anon.requestOK,
			AuthMarkerPresent: authMarker, AnonymousMarkerPresent: anonMarker,
			AuthPathMatches: auth.pathMatches, AnonymousPathMatches: anon.pathMatches,
			AuthBodyReadOK: auth.bodyReadOK, AnonymousBodyReadOK: anon.bodyReadOK,
			AuthErrorKind: auth.errorKind, AnonymousErrorKind: anon.errorKind,
		}
		report.SessionVerification = diagnostic
		if !verified {
			report.AuthStatus = "session-verification-failed"
			report.Status = "partial"
			report.Errors = []string{"configured session did not establish cookie-dependent access to the approved verification resource"}
			report.Stats.Errors = 1

			return report, nil
		}
		report.AuthStatus = "authenticated_verified_with_cookie"
		// Success is expressed by AuthStatus; only failed verifications
		// carry diagnostics, preserving the existing report contract.
		report.SessionVerification = nil
	}

	queue := []string{target.String()}
	queued := map[string]bool{target.String(): true}
	requested := map[string]bool{}
	crawlSeen := map[string]bool{}
	responses := map[string]Response{}
	endpoints := map[string]map[string]bool{}
	tech := map[string]Technology{}
	formSeen := map[string]bool{}
	cookieSeen := map[string]bool{}
	addEndpoint := func(u *url.URL) {
		key := u.String()
		p := endpoints[key]
		if p == nil {
			p = map[string]bool{}
			endpoints[key] = p
		}
		for name := range u.Query() {
			if name == "" {
				continue
			}
			p[name] = true
		}
	}
	fetch := func(raw string) (Response, bool) {
		u, err := url.Parse(raw)
		if err != nil || !inScope(u) || stateChangingQuery(raw) || sessionTerminatingURL(u) {
			return Response{}, false
		}
		raw = normalizeURL(u).String()
		if cached, ok := responses[raw]; ok {
			return cached, true
		}
		if requested[raw] {
			return Response{}, false
		}
		requested[raw] = true
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
		if err != nil {
			return Response{}, false
		}
		req.Header.Set("User-Agent", "vulnora/0.5 (authorized security assessment)")
		if cfg.Cookie != "" {
			req.Header.Set("Cookie", cfg.Cookie)
		}
		crawlClient := *client
		crawlClient.CheckRedirect = func(next *http.Request, via []*http.Request) error {
			if sessionTerminatingURL(next.URL) {
				return http.ErrUseLastResponse
			}
			return client.CheckRedirect(next, via)
		}
		res, err := crawlClient.Do(req)
		if err != nil {
			report.Errors = append(report.Errors, fmt.Sprintf("%s: %v", raw, err))
			return Response{}, false
		}
		defer res.Body.Close()
		if !inScope(res.Request.URL) {
			report.Errors = append(report.Errors, fmt.Sprintf("blocked out-of-scope redirect from %s", raw))
			return Response{}, false
		}
		data, err := io.ReadAll(io.LimitReader(res.Body, cfg.MaxBytes))
		if err != nil {
			report.Errors = append(report.Errors, fmt.Sprintf("%s: %v", raw, err))
			return Response{}, false
		}
		if res.StatusCode >= 300 && res.StatusCode < 400 {
			location := res.Header.Get("Location")
			if location != "" {
				ref, e := url.Parse(location)
				if e == nil && !inScope(res.Request.URL.ResolveReference(ref)) {
					report.Errors = append(report.Errors, fmt.Sprintf("out-of-scope redirect blocked from %s", raw))
				}
			}
		}
		r := Response{URL: normalizeURL(res.Request.URL).String(), StatusCode: res.StatusCode, Header: res.Header.Clone(), Body: string(data)}
		responses[raw] = r
		responses[r.URL] = r
		return r, true
	}
	modules := BuiltinModules()
	for len(queue) > 0 && (cfg.MaxPages == UnlimitedPages || len(report.Checked) < cfg.MaxPages) {
		current := queue[0]
		queue = queue[1:]
		if crawlSeen[current] {
			continue
		}
		crawlSeen[current] = true
		r, ok := fetch(current)
		if !ok {
			continue
		}
		// Static files are fetchable only through explicit rules/workflows, never as crawl pages.
		if staticAssetURL(mustURL(r.URL)) {
			continue
		}
		if !contains(report.Checked, r.URL) {
			report.Checked = append(report.Checked, r.URL)
		}
		addEndpoint(mustURL(r.URL))
		if looksLikeLogin(r.URL, r.Body) {
			report.Stats.AuthRedirects++
			if report.AuthStatus != "authenticated_verified_with_cookie" && report.AuthStatus != "authenticated_verified_with_credentials" {
				if cfg.Cookie != "" {
					report.AuthStatus = "login-page-observed-with-cookie"
				} else {
					report.AuthStatus = "login-page-observed"
				}
			}
		}
		// Discovery-only mode is pure reconnaissance: it crawls and records the
		// attack surface (endpoints, forms, technologies) but runs no detection
		// modules and produces no findings. Technology fingerprinting is kept —
		// it reads response headers that are already present and is discovery,
		// not assessment.
		if !cfg.DiscoveryOnly {
			for _, m := range modules {
				report.Findings = append(report.Findings, m.Check(r)...)
			}
			report.Findings = append(report.Findings, verifyPHPInfo(r)...)
		}
		fingerprint(r, tech)
		recordCookieObservations(r, cookieSeen, &report)
		if !isHTML(r.Header.Get("Content-Type"), r.Body) {
			continue
		}
		for _, form := range extractForms(r.URL, r.Body) {
			if !inScope(mustURL(form.Action)) {
				continue
			}
			key := form.ID
			if key == "" {
				key = form.Page + "|" + form.Action + "|" + form.Method + "|" + strings.Join(form.Fields, ",")
			}
			if !formSeen[key] {
				formSeen[key] = true
				report.Forms = append(report.Forms, form)
			}
		}
		for _, candidate := range extractLinks(r.URL, r.Body) {
			u, err := url.Parse(candidate)
			if err != nil || !inScope(u) || stateChangingQuery(candidate) || sessionTerminatingURL(u) {
				continue
			}
			u = normalizeURL(u)
			if staticAssetURL(u) {
				continue
			}
			addEndpoint(u)
			key := u.String()
			if !queued[key] && (cfg.MaxPages == UnlimitedPages || len(queued) < cfg.MaxPages*20) {
				queue = append(queue, key)
				queued[key] = true
			}
		}
	}
	// Rule probes have a separate accounting budget and never increase PagesCrawled.
	for _, rule := range rules {
		ruleURL := root.ResolveReference(&url.URL{Path: rule.Path}).String()
		if !inScope(mustURL(ruleURL)) || stateChangingQuery(ruleURL) {
			continue
		}
		ruleURL = normalizeURL(mustURL(ruleURL)).String()
		before := report.Stats.RequestsTotal
		r, ok := fetch(ruleURL)
		report.Stats.RuleRequests += report.Stats.RequestsTotal - before
		if !ok {
			continue
		}
		if !contains(report.RuleChecked, ruleURL) {
			report.RuleChecked = append(report.RuleChecked, ruleURL)
		}
		// A 404 page containing a matching string must not be reported as confirmed exposure.
		if r.StatusCode < 200 || r.StatusCode >= 400 {
			continue
		}
		value := r.Body
		subject := "response body"
		if rule.Header != "" {
			value = r.Header.Get(rule.Header)
			subject = "response header " + rule.Header
		}
		if strings.Contains(strings.ToLower(value), strings.ToLower(rule.Contains)) {
			report.Findings = append(report.Findings, Finding{VulnerabilityID: rule.VulnerabilityID, RuleID: rule.ID, Name: rule.Name, Severity: rule.Severity, Status: "potential", URL: ruleURL, Evidence: fmt.Sprintf("%s contains %q", subject, rule.Contains), Description: rule.Description, Remediation: rule.Remediation})
		}
	}
	// Declarative workflows reuse the same scoped, authenticated and cached HTTP client.
	// Each workflow may only reference allowlisted Go operations.
	resolveWorkflowPath := func(path string) *url.URL {
		// Parameter mutation operations return fully qualified URLs. Parse
		// these URLs instead of escaping them as relative path components.
		// The downstream inScope check still enforces the selected target.
		if strings.HasPrefix(path, "http://") || strings.HasPrefix(path, "https://") {
			parsed, err := url.Parse(path)
			if err != nil || parsed.User != nil || parsed.Host == "" {
				return nil
			}
			return normalizeURL(parsed)
		}
		ref := &url.URL{Path: path}
		if strings.HasPrefix(path, "/") {
			return normalizeURL(root.ResolveReference(ref))
		}
		// Treat an extensionless, path-scoped start URL as its directory,
		// even when the user omits the trailing slash. Path-scope enforcement
		// remains unchanged: sibling paths and other origins are forbidden.
		base := target
		if cfg.Scope == "path" && !strings.HasSuffix(target.Path, "/") &&
			!strings.HasSuffix(strings.ToLower(target.Path), ".php") {
			copyTarget := *target
			copyTarget.Path += "/"
			copyTarget.RawPath = ""
			base = &copyTarget
		}
		return normalizeURL(base.ResolveReference(ref))
	}
	fiWorkflowPresent := false
	for _, def := range defs {
		if def.ForEach == "file_parameter" {
			fiWorkflowPresent = true
		}
	}
	state := assessment.New()
	recordWorkflowFinding := func(f *workflow.Finding, address string) {
		if f == nil {
			return
		}
		if address == "" {
			address = f.URL
		}
		// Grant only capabilities backed by confirmed evidence, never potential findings.
		verifiedOps := []string{}
		for _, rec := range f.EvidenceRecords {
			if rec.Observation == "condition satisfied" {
				verifiedOps = append(verifiedOps, rec.Operation)
			}
		}
		for _, name := range f.Provides {
			state.Grant(assessment.Capability{Name: name, SourceWorkflow: f.ID, SourceURL: address, Parameter: f.Parameter, EvidenceOperations: verifiedOps}, f.Status)
		}
		if f.Kind == "observation" {
			report.Observations = append(report.Observations, Finding{Kind: f.Kind, VulnerabilityID: f.VulnerabilityID, RuleID: f.ID, Name: f.Name, Severity: f.Severity, Status: f.Status, URL: address, Parameter: f.Parameter, Evidence: f.Evidence, Description: f.Description, Remediation: f.Remediation, Requires: f.Requires, Provides: f.Provides, EvidenceRecords: f.EvidenceRecords, Verification: f.Verification, CWE: f.CWE, OWASP: f.OWASP, Area: f.Area, References: f.References, MappingBasis: declaredBasis(f)})
		} else {
			report.Findings = append(report.Findings, Finding{Kind: f.Kind, VulnerabilityID: f.VulnerabilityID, RuleID: f.ID, Name: f.Name, Severity: f.Severity, Status: f.Status, URL: address, Parameter: f.Parameter, Evidence: f.Evidence, Description: f.Description, Remediation: f.Remediation, Requires: f.Requires, Provides: f.Provides, EvidenceRecords: f.EvidenceRecords, Verification: f.Verification, CWE: f.CWE, OWASP: f.OWASP, Area: f.Area, References: f.References, MappingBasis: declaredBasis(f)})
		}
	}
	// P289: Reserve fixed-cost, independently authorized lab workflows before
	// dynamic GET controls. Reservation does not authorize a workflow or change
	// the global ceiling; only its existing eligibility gate can do that.
	// Each operator is reserved at most once and released upon reaching it.
	type boundedReservation struct{ active, total int }
	pendingReservations := map[string]boundedReservation{}
	hasBoundedOperator := func(operator string) bool {
		for _, candidate := range defs {
			if len(candidate.Steps) == 1 && candidate.Steps[0].Use == operator {
				return true
			}
		}
		return false
	}
	if privateDVWA && cfg.MaxRequests >= 7 && os.Getenv("VULNORA_SESSION_COOKIE") != "" && hasBoundedOperator("verify.dvwa_command_bounded") {
		pendingReservations["verify.dvwa_command_bounded"] = boundedReservation{7, 7}
	}
	ip := net.ParseIP(target.Hostname())
	privateMutillidaeLab := cfg.AuthorizeLab && cfg.Active && cfg.Scope == "path" && target.Scheme == "http" && target.EscapedPath() == "/mutillidae/" && ip != nil && ip.To4() != nil && (ip.IsPrivate() || ip.IsLoopback())
	if privateMutillidaeLab && cfg.Cookie != "" && cfg.MaxRequests >= 3 && os.Getenv("VULNORA_R3_UPLOAD_APPROVED") == "YES" && hasBoundedOperator("verify.mutillidae_upload_bounded") {
		pendingReservations["verify.mutillidae_upload_bounded"] = boundedReservation{2, 3}
	}
	r8FixtureURL := target.String()
	if !r8lifecycle.Eligible(r8FixtureURL) && (target.EscapedPath() == "/" || target.EscapedPath() == "") && target.Hostname() == "127.0.0.1" {
		candidate := target.ResolveReference(&url.URL{Path: "/r8-session-fixture.php"}).String()
		for discovered := range endpoints {
			if strings.Split(discovered, "?")[0] == candidate {
				r8FixtureURL = candidate
				break
			}
		}
	}
	if cfg.Active && cfg.AuthorizeLab && cfg.Scope == "path" && r8lifecycle.Eligible(r8FixtureURL) && cfg.Cookie == "" && cfg.SessionCookieEnv == "" && cfg.AuthContextsFile == "" && cfg.MaxRequests >= 7 && os.Getenv("VULNORA_R8_LIFECYCLE_APPROVED") == "YES" && hasBoundedOperator("verify.r8_lifecycle_fixture") {
		pendingReservations["verify.r8_lifecycle_fixture"] = boundedReservation{7, 7}
	}
	r8AuthzURL := target.ResolveReference(&url.URL{Path: r8authorization.PositivePath}).String()
	r8AuthzDiscovered := false
	if target.Hostname() == "127.0.0.1" && (target.EscapedPath() == "/" || target.EscapedPath() == "") {
		for discovered := range endpoints {
			if strings.Split(discovered, "?")[0] == r8AuthzURL {
				r8AuthzDiscovered = true
				break
			}
		}
	}
	if cfg.Active && cfg.AuthorizeLab && cfg.Scope == "path" && r8AuthzDiscovered && cfg.Cookie == "" && cfg.SessionCookieEnv == "" && cfg.AuthContextsFile == "" && os.Getenv("VULNORA_R8_AUTHZ_APPROVED") == "YES" && hasBoundedOperator("verify.r8_authorization_fixture") {
		pendingReservations["verify.r8_authorization_fixture"] = boundedReservation{8, 8}
	}
	reservedBudget := func() (active, total int) {
		for _, reservation := range pendingReservations {
			active += reservation.active
			total += reservation.total
		}
		return active, total
	}
	// Preserve one request for read-only reflection triage in explicitly
	// authorized larger-budget labs. Discovery happens before workflows, so
	// reserve only when an eligible text-like GET field was actually found.
	// A disabled auto-probe mode or a target without suitable inputs must not
	// lose workflow capacity.
	reflectionReservation := 0
	if cfg.Active && !cfg.DisableAutoProbes && cfg.MaxActiveRequests >= 24 {
		for _, form := range report.Forms {
			if !strings.EqualFold(form.Method, http.MethodGet) || riskyAction(form.Action) {
				continue
			}
			u, parseErr := url.Parse(form.Action)
			if parseErr != nil || u == nil || !inScope(u) || stateChangingQuery(u.String()) {
				continue
			}
			for _, control := range form.Controls {
				if control.Role == "testable_input" && !control.Disabled && !riskyParameter(control.Name) {
					reflectionReservation = 1
					break
				}
			}
			if reflectionReservation != 0 {
				break
			}
		}
	}
	workflowActiveLimit := cfg.MaxActiveRequests - reflectionReservation
	activeLimitBeforeR5 := func() int { reserved, _ := reservedBudget(); return workflowActiveLimit - reserved }
	remainingTotalReservation := func() int { _, reserved := reservedBudget(); return reserved }
	// Run the existing seven-request DVWA R5 verifier ahead of other bounded
	// workflows only when the exact approved private-lab session is supplied.
	// The verifier still independently validates effective DVWA Low mode.
	executionDefs := prioritizeDVWABoundedCommand(defs,
		privateDVWA && cfg.SessionCookieEnv == "VULNORA_SESSION_COOKIE" &&
			cfg.MaxRequests >= 7 && os.Getenv("VULNORA_SESSION_COOKIE") != "")
	for _, def := range executionDefs {
		// First-class CVE proofs use the same scoped transport as the ordinary
		// workflow engine, but are opt-in active checks with a hard four-request
		// budget. Candidate URLs come only from the scan's scope/discovery.
		cveMarkerProof := len(def.Steps) == 1 && (def.Steps[0].Use == "verify.cve_2024_4577_marker" || def.Steps[0].Use == "verify.cve_2017_9841_marker")
		cveProofTarget := ""
		if cveMarkerProof {
			reason := ""
			if !cfg.Active || !cfg.AuthorizeLab {
				reason = "bounded CVE code-execution marker proof requires -active and -authorize-lab"
			} else if cfg.MaxRequests == 0 {
				reason = "CVE code-execution marker proof requires a finite total HTTP request budget"
			} else if report.Stats.RequestsTotal+4 > cfg.MaxRequests || report.Stats.ActiveRequests+3 > workflowActiveLimit {
				reason = "insufficient total or active budget for four bounded CVE proof requests"
			} else if def.Steps[0].Use == "verify.cve_2017_9841_marker" {
				endpoint := resolveWorkflowPath("./vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php")
				if endpoint != nil && inScope(endpoint) && !riskyAction(endpoint.String()) {
					endpoint.RawQuery = ""
					cveProofTarget = endpoint.String()
				}
				if cveProofTarget == "" {
					reason = "PHPUnit eval-stdin endpoint falls outside scan scope"
				}
			} else {
				candidates := []string{}
				if strings.HasSuffix(strings.ToLower(target.Path), ".php") && target.RawQuery == "" && !riskyAction(target.String()) {
					candidates = append(candidates, target.String())
				}
				for raw := range endpoints {
					u, parseErr := url.Parse(raw)
					if parseErr != nil || u == nil || u.RawQuery != "" || !inScope(u) ||
						!strings.HasSuffix(strings.ToLower(u.Path), ".php") || riskyAction(raw) {
						continue
					}
					candidates = append(candidates, u.String())
				}
				if len(candidates) == 0 {
					reason = "not_applicable: no discovered safe in-scope PHP script for CGI argument injection"
				} else {
					sort.Strings(candidates)
					cveProofTarget = candidates[0]
					if strings.HasSuffix(strings.ToLower(target.Path), ".php") && target.RawQuery == "" && !riskyAction(target.String()) {
						cveProofTarget = target.String()
					}
				}
			}
			if reason != "" {
				report.Stats.WorkflowsSkipped++
				report.SkippedWorkflows = append(report.SkippedWorkflows, WorkflowSkip{ID: def.ID, Reason: reason})
				continue
			}
		}
		// P47.7: enforce R5 eligibility before workflow requests.
		commandLabDefinition := false
		for _, commandStep := range def.Steps {
			if commandStep.Use == "verify.command_injection_lab" {
				commandLabDefinition = true
				break
			}
		}

		if commandLabDefinition {
			// R5 positive fixture may also be reached from the disposable lab's
			// root crawl, but ONLY after the exact named fixture was discovered.
			// Generic sites, unlisted endpoints, and non-loopback hosts remain gated.
			positiveFixtureDiscovered := false
			if def.ID == "php-controlled-command-vulnerable" {
				for endpoint := range endpoints {
					parsedEndpoint, parseErr := url.Parse(endpoint)
					if parseErr == nil && parsedEndpoint.Host == target.Host && parsedEndpoint.Path == "/command-vulnerable.php" {
						positiveFixtureDiscovered = true
						break
					}
				}
			}
			approvedCommandFixture := cfg.Active && cfg.AuthorizeLab &&
				target.Scheme == "http" &&
				(target.Hostname() == "127.0.0.1" || target.Hostname() == "::1") &&
				target.RawQuery == "" &&
				((def.ID == "php-controlled-command-secure" && target.Path == "/command-secure.php") ||
					(def.ID == "php-controlled-command-vulnerable" && target.Path == "/" && positiveFixtureDiscovered))

			if !approvedCommandFixture {
				report.Stats.WorkflowsSkipped++
				report.SkippedWorkflows = append(
					report.SkippedWorkflows,
					WorkflowSkip{
						ID:     def.ID,
						Reason: "not_applicable: R5 control requires explicit authorization and an exact loopback endpoint",
					},
				)
				continue
			}
		}

		// Exact loopback R4 canary: allow automatic lab-root assessment only
		// after discovery of the named owned fixture, with active consent.
		if def.ID == "php-controlled-deserialization-vulnerable" {
			fixtureFound := false
			for raw := range endpoints {
				u, parseErr := url.Parse(raw)
				if parseErr == nil && u.Host == target.Host && u.Path == "/deser-vulnerable.php" {
					fixtureFound = true
					break
				}
			}
			// Preserve explicit legacy fixture workflows that the caller opted
			// into with RequireWorkflows, while the installed automatic catalog
			// uses the stricter discovered-and-authorized root gate.
			// An explicitly supplied workflow directory is not permission to run
			// the source-attested localhost R4 object fixture on a remote app.
			// Retain the old explicit-fixture behavior on exact loopback only.
			if (!cfg.RequireWorkflows || (target.Hostname() != "127.0.0.1" && target.Hostname() != "::1")) && (!cfg.Active || !cfg.AuthorizeLab || target.Scheme != "http" ||
				(target.Hostname() != "127.0.0.1" && target.Hostname() != "::1") ||
				target.Path != "/" || target.RawQuery != "" || !fixtureFound) {
				report.Stats.WorkflowsSkipped++
				report.SkippedWorkflows = append(report.SkippedWorkflows, WorkflowSkip{ID: def.ID, Reason: "not_applicable: R4 fixed canary requires authorized localhost root and discovered exact lab fixture"})
				continue
			}
		}
		if len(def.Steps) == 1 && def.Steps[0].Use == "advisory.upstream_affected" {
			// Evaluated after version fingerprinting, without HTTP operations.
			continue
		}
		if filter, enabled := cfg.DiscoveryFilters[def.ID]; enabled {
			matches := discoveryMatches(filter, endpoints, report.Forms)
			if len(matches) == 0 {
				report.Stats.WorkflowsSkipped++
				report.SkippedWorkflows = append(report.SkippedWorkflows, WorkflowSkip{ID: def.ID, Reason: "not_applicable: no discovered in-scope GET parameter matches profile criteria"})
				continue
			}
		}
		if missing := state.Missing(def.Requires); len(missing) != 0 {
			report.Stats.WorkflowsSkipped++
			report.SkippedWorkflows = append(report.SkippedWorkflows, WorkflowSkip{ID: def.ID, Reason: "missing verified capability: " + strings.Join(missing, ", ")})
			continue
		}
		if len(def.Steps) == 1 && def.Steps[0].Use == "verify.r6_sqlite_lab" {
            if cfg.R6LegacyProof {
                report.Stats.WorkflowsSkipped++
                report.SkippedWorkflows = append(report.SkippedWorkflows, WorkflowSkip{ID: def.ID, Reason: "explicit legacy R6 proof selected; avoid duplicate verification"})
                continue
            }
            // The declarative definition, not the CLI, selects this verifier.
            // It only runs for an unauthenticated, expressly approved loopback
            // site that has sufficient remaining request capacity.
            reason := ""
            switch {
            case !cfg.Active || !cfg.AuthorizeLab || cfg.Scope != "path" ||
                cfg.Cookie != "" || cfg.SessionCookieEnv != "" || cfg.AuthContextsFile != "":
                reason = "requires authorized unauthenticated loopback path scan"
            case cfg.MaxRequests == 0 || cfg.MaxActiveRequests < r6sqlite.RequestBudget ||
                report.Stats.RequestsTotal+r6sqlite.RequestBudget > cfg.MaxRequests ||
                report.Stats.ActiveRequests+r6sqlite.RequestBudget > workflowActiveLimit:
                reason = "insufficient bounded request capacity for R6 SQLite source-attested proof"
            default:
                if err := r6sqlite.Validate(target.String(), cfg.Scope, "workflow-report.json", cfg.Active, cfg.AuthorizeLab, cfg.MaxRequests, cfg.MaxActiveRequests); err != nil {
                    reason = "not_applicable: R6 proof requires approved 127.0.0.1 root and finite limits"
                }
            }
            if reason != "" {
                report.Stats.WorkflowsSkipped++
                report.SkippedWorkflows = append(report.SkippedWorkflows, WorkflowSkip{ID: def.ID, Reason: reason})
                continue
            }
            // Empty LabDir uses the pinned PHP sources embedded in the CLI.
            // Explicit VULNORA_LAB_DIR keeps file-based attestation fail-closed.
            fixtureDir := cfg.LabDir
            var ev r6sqlite.Evidence
            runCtx := contract.WithR6SQLiteSettings(ctx, contract.R6SQLiteSettings{
                Target: target.String(), LabDir: fixtureDir, Timeout: cfg.Timeout,
            })
            runCtx = contract.WithR6SQLiteSink(runCtx, func(result r6sqlite.Evidence) { ev = result })
            _, runErr := workflow.Execute(runCtx, def, reg, nil)
            report.Stats.RequestsTotal += ev.Requests
            report.Stats.ActiveRequests += ev.Requests
            report.Stats.WorkflowRequests += ev.Requests
            report.Stats.WorkflowHTTPGets += ev.Requests
            if ev.Requests > 0 { report.Stats.SQLControlGets += ev.Requests - 1 }
            if runErr != nil {
                ev.Status = "inconclusive"
                ev.Reason = "R6 workflow execution failed validation or runtime prerequisites"
            }
            report.R6SQLLab = &ev
            item := ParameterAssessment{
                Workflow: def.ID, Method: "GET",
                URL: target.ResolveReference(&url.URL{Path: "/sql-vulnerable.php"}).String(),
                Parameter: "item", Outcome: ev.Status, Reason: ev.Reason,
            }
            if ev.Status == "confirmed_bounded_sql_query_effect" && ev.SourceAttested && ev.Requests == r6sqlite.RequestBudget {
                item.Outcome = "confirmed"
                report.Findings = append(report.Findings, Finding{
                    Kind: "finding", RuleID: def.ID, VulnerabilityID: def.VulnerabilityID,
                    Name: "Controlled SQLite query manipulation verified in owned loopback PHP fixture",
                    Severity: def.Severity, Status: "confirmed", URL: item.URL, Parameter: "item",
                    Evidence: "Source SHA-256, repeated positive/negative SQL responses and invalid-input controls verified; fixed read-only lab queries only",
                    VerifiedEffect: "Bounded SQLite SELECT changes output for fixed true and false conditions; matched prepared statement does not",
                    ExploitabilityStatus: "bounded_effect_verified",
                    CVSSNotScoredReason: "Only a fixed lab query effect is verified; production exploitability and wider data access not established",
                    Description: def.Description, Remediation: def.Remediation,
                })
            } else if ev.Status == "" {
                item.Outcome = "inconclusive"
                item.Reason = "R6 operator provided no validated source-attested evidence"
            }
            report.ParameterAssessments = append(report.ParameterAssessments, item)
            report.Stats.WorkflowsExecuted++
            continue
        }
		if len(def.Steps) == 1 && def.Steps[0].Use == "verify.r2_session_progress" {
			if r2ProgressTarget == nil {
				report.Stats.WorkflowsSkipped++
				report.SkippedWorkflows = append(report.SkippedWorkflows, WorkflowSkip{ID: def.ID, Reason: "no explicitly approved loopback -r2-progress-url endpoint configured"})
				continue
			}
			if cfg.MaxRequests == 0 || report.Stats.RequestsTotal+1 > cfg.MaxRequests || report.Stats.ActiveRequests+1 > workflowActiveLimit {
				report.Stats.WorkflowsSkipped++
				report.SkippedWorkflows = append(report.SkippedWorkflows, WorkflowSkip{ID: def.ID, Reason: "R2 bounded multipart request budget exhausted"})
				continue
			}
			var diagnostic contract.R2ProgressDiagnostic
			runCtx := contract.WithR2ProgressSettings(ctx, contract.R2ProgressSettings{URL: r2ProgressTarget.String(), Timeout: cfg.Timeout, Approved: true})
			runCtx = contract.WithR2ProgressSink(runCtx, func(d contract.R2ProgressDiagnostic) { diagnostic = d })
			_, runErr := workflow.Execute(runCtx, def, reg, nil)
			report.Stats.RequestsTotal += diagnostic.Requests
			report.Stats.ActiveRequests += diagnostic.Requests
			report.Stats.WorkflowRequests += diagnostic.Requests
			item := ParameterAssessment{Workflow: def.ID, Method: "POST", URL: r2ProgressTarget.String(), Outcome: diagnostic.Outcome, Reason: diagnostic.Reason}
			if runErr != nil {
				item.Outcome = "inconclusive"
				item.Reason = "R2 fixture verification execution error"
			}
			if item.Outcome == "" {
				item.Outcome = "inconclusive"
				item.Reason = "R2 fixture returned no assessable metadata"
			}
			report.ParameterAssessments = append(report.ParameterAssessments, item)
			report.Stats.WorkflowsExecuted++
			continue
		}
		if len(def.Steps) == 1 && def.Steps[0].Use == "verify.cgi_prerequisite" {
			if cgiTarget == nil {
				report.Stats.WorkflowsSkipped++
				report.SkippedWorkflows = append(report.SkippedWorkflows, WorkflowSkip{ID: def.ID, Reason: "no separately authorized in-scope -cgi-check-url configured"})
				continue
			}
			if !r2CGIBudgetAvailable(report.Stats.RequestsTotal, report.Stats.ActiveRequests, cfg.MaxRequests, workflowActiveLimit) {
				report.Stats.WorkflowsSkipped++
				report.SkippedWorkflows = append(report.SkippedWorkflows, WorkflowSkip{ID: def.ID, Reason: "CGI prerequisite total or active HTTP budget exhausted"})
				continue
			}
			var diag contract.CGIPrereqDiagnostic
			runCtx := contract.WithCGIPrereqSettings(ctx, contract.CGIPrereqSettings{URL: cgiTarget.String(), Timeout: cfg.Timeout})
			runCtx = contract.WithCGIPrereqSink(runCtx, func(d contract.CGIPrereqDiagnostic) { diag = d })
			_, runErr := workflow.Execute(runCtx, def, reg, nil)
			report.Stats.RequestsTotal += diag.Requests
			report.Stats.WorkflowRequests += diag.Requests
			report.Stats.ActiveRequests += diag.Requests
			report.CGIPrerequisite = &CGIPrerequisiteEvidence{URL: cgiTarget.String(), HTTPStatus: diag.HTTPStatus, Outcome: diag.Outcome, Reason: diag.Reason, Requests: diag.Requests}
			if runErr != nil {
				report.CGIPrerequisite.Outcome = "inconclusive"
				report.CGIPrerequisite.Reason = "CGI operator error"
			}
			report.ParameterAssessments = append(report.ParameterAssessments, ParameterAssessment{Workflow: def.ID, Method: "GET", URL: cgiTarget.String(), Outcome: report.CGIPrerequisite.Outcome, Reason: report.CGIPrerequisite.Reason})
			report.Stats.WorkflowsExecuted++
			continue
		}
		if len(def.Steps) == 1 && def.Steps[0].Use == "verify.dvwa_command_bounded" {
			// Seven requests are now available to this workflow (if the
			// shared total-request budget and auth prerequisites permit it).
			delete(pendingReservations, "verify.dvwa_command_bounded")
			// Automatic catalog consideration is always safe, but actual POST
			// verification is restricted to an expressly authorized private
			// /dvwa/ laboratory, a matching authenticated session, and a hard
			// global budget with seven requests reserved before execution.
			reason := ""
			switch {
			case !privateDVWA:
				reason = "requires -authorize-lab -active -scope path and a private HTTP /dvwa/ root"
			case cfg.MaxRequests == 0:
				reason = "requires a finite -max-requests ceiling"
			case report.Stats.RequestsTotal+7 > cfg.MaxRequests || report.Stats.ActiveRequests+7 > cfg.MaxActiveRequests:
				reason = "insufficient shared request budget for bounded R5 assessment"
			case os.Getenv("VULNORA_SESSION_COOKIE") == "":
				reason = "authenticated DVWA session missing from VULNORA_SESSION_COOKIE environment variable"
			}
			if reason != "" {
				report.Stats.WorkflowsSkipped++
				report.SkippedWorkflows = append(report.SkippedWorkflows, WorkflowSkip{ID: def.ID, Reason: reason})
				continue
			}
			var diagnostic contract.DVWACommandDiagnostic
			runCtx := contract.WithDVWACommandSettings(ctx, contract.DVWACommandSettings{
				Target: target.String(), CookieEnv: "VULNORA_SESSION_COOKIE", Active: true, Authorized: true,
				Timeout: min(cfg.Timeout, 15*time.Second),
			})
			runCtx = contract.WithDVWACommandSink(runCtx, func(d contract.DVWACommandDiagnostic) { diagnostic = d })
			result, runErr := workflow.Execute(runCtx, def, reg, nil)
			// dvwacmd has an independent hard seven-request ceiling and
			// redirect refusal; reservation above ensures the global ceiling.
			report.Stats.RequestsTotal += diagnostic.Requests
			report.Stats.WorkflowRequests += diagnostic.Requests
			report.Stats.ActiveRequests += diagnostic.Requests
			item := ParameterAssessment{Workflow: def.ID, Method: "POST", URL: target.ResolveReference(&url.URL{Path: "vulnerabilities/exec/"}).String(), Parameter: "ip"}
			switch {
			case runErr != nil:
				item.Outcome = "inconclusive"
				item.Reason = "bounded DVWA command verification failed; prerequisites or transport may be unavailable"
				report.Errors = append(report.Errors, "workflow "+def.ID+": bounded DVWA command verification failed")
			case result != nil:
				item.Outcome = "confirmed"
				item.Reason = "two controlled shell-output markers, repeated baseline and security pre/post checks verified; lab-only"
				recordWorkflowFinding(result, item.URL)
			case diagnostic.Outcome == "not_demonstrated":
				item.Outcome = "not_observed"
				item.Reason = diagnostic.Reason
			default:
				item.Outcome = "inconclusive"
				item.Reason = diagnostic.Reason
				if item.Reason == "" {
					item.Reason = "bounded DVWA verification produced no conclusive result"
				}
			}
			report.ParameterAssessments = append(report.ParameterAssessments, item)
			report.Stats.WorkflowsExecuted++
			continue
		}
		if len(def.Steps) == 1 && def.Steps[0].Use == "verify.mutillidae_upload_bounded" {
			delete(pendingReservations, "verify.mutillidae_upload_bounded")
			// R3 active verification is opt-in and only on the exact private lab.
			// The fixed operator performs one preflight and two inert uploads.
			ip := net.ParseIP(target.Hostname())
			privateMutillidae := cfg.AuthorizeLab && cfg.Active && cfg.Scope == "path" && target.Scheme == "http" && target.EscapedPath() == "/mutillidae/" && ip != nil && ip.To4() != nil && (ip.IsPrivate() || ip.IsLoopback())
			reason := ""
			switch {
			case !privateMutillidae:
				reason = "requires -authorize-lab -active -scope path and private HTTP /mutillidae/ root"
			case os.Getenv("VULNORA_R3_UPLOAD_APPROVED") != "YES":
				reason = "explicit VULNORA_R3_UPLOAD_APPROVED=YES required for two inert file submissions"
			case cfg.Cookie == "":
				reason = "authenticated Mutillidae session cookie required"
			case cfg.MaxRequests == 0:
				reason = "finite -max-requests ceiling required"
			case report.Stats.RequestsTotal+3 > cfg.MaxRequests || report.Stats.ActiveRequests+2 > workflowActiveLimit:
				reason = "insufficient remaining request budget for bounded R3 controls"
			}
			if reason != "" {
				report.Stats.WorkflowsSkipped++
				report.SkippedWorkflows = append(report.SkippedWorkflows, WorkflowSkip{ID: def.ID, Reason: reason})
				continue
			}
			cookie := cfg.Cookie

			var diagnostic contract.MutillidaeUploadDiagnostic
			runCtx := contract.WithMutillidaeUploadSettings(ctx, contract.MutillidaeUploadSettings{Target: target.String(), Cookie: cookie, Timeout: cfg.Timeout, Active: true, Authorized: true})
			runCtx = contract.WithMutillidaeUploadSink(runCtx, func(d contract.MutillidaeUploadDiagnostic) { diagnostic = d })
			result, runErr := workflow.Execute(runCtx, def, reg, nil)
			report.Stats.RequestsTotal += diagnostic.Requests
			report.Stats.WorkflowRequests += diagnostic.Requests
			if diagnostic.Requests > 1 {
				report.Stats.ActiveRequests += diagnostic.Requests - 1
			}
			item := ParameterAssessment{Workflow: def.ID, Method: "POST", URL: target.ResolveReference(&url.URL{Path: "index.php", RawQuery: "page=upload-file.php"}).String(), Parameter: "filename"}
			switch {
			case runErr != nil:
				item.Outcome = "inconclusive"
				item.Reason = "bounded R3 control failed; prerequisites or transport unavailable"
				report.Errors = append(report.Errors, "workflow "+def.ID+": bounded R3 assessment error")
			case diagnostic.Requests < 3:
				item.Outcome = "not_assessed"
				item.Reason = diagnostic.Reason
			case result != nil:
				item.Outcome, item.Reason = mutillidaeR3PolicyOutcome(diagnostic)
			default:
				// A complete bounded test can still produce an unrecognized
				// response. Preserve only classification signals, not bodies.
				item.Outcome, item.Reason = mutillidaeR3PolicyOutcome(diagnostic)
			}
			report.ParameterAssessments = append(report.ParameterAssessments, item)
			// Only validated level-0 extension acceptance is a policy finding.
			// File execution, retrievability and broader impact remain unverified.
			if runErr == nil {
				if finding, established := mutillidaeR3ExtensionFinding(diagnostic, item); established {
					report.Findings = append(report.Findings, finding)
				}
			}
			if item.Outcome == "not_assessed" {
				report.Stats.WorkflowsSkipped++
				report.SkippedWorkflows = append(report.SkippedWorkflows, WorkflowSkip{ID: def.ID, Reason: item.Reason})
			} else {
				report.Stats.WorkflowsExecuted++
			}
			continue
		}
		if def.ID == "r8-controlled-authorization" && len(def.Steps) == 1 && def.Steps[0].Use == "verify.r8_authorization_fixture" {
			delete(pendingReservations, "verify.r8_authorization_fixture")
			reason := ""
			switch {
			case !cfg.Active || !cfg.AuthorizeLab || os.Getenv("VULNORA_R8_AUTHZ_APPROVED") != "YES":
				reason = "requires explicit R8 authorization fixture approval"
			case cfg.Scope != "path" || !r8AuthzDiscovered || !r8authorization.Eligible(r8AuthzURL):
				reason = "exact discovered loopback positive fixture required"
			case cfg.Cookie != "" || cfg.SessionCookieEnv != "" || cfg.AuthContextsFile != "":
				reason = "cannot reuse existing authentication contexts"
			case cfg.MaxRequests == 0 || report.Stats.RequestsTotal+8 > cfg.MaxRequests || report.Stats.ActiveRequests+8 > workflowActiveLimit:
				reason = "eight-request finite budget required"
			}
			if reason != "" {
				report.Stats.WorkflowsSkipped++
				report.SkippedWorkflows = append(report.SkippedWorkflows, WorkflowSkip{ID: def.ID, Reason: reason})
				continue
			}
			diagnostic, runErr := r8authorization.Run(ctx, r8AuthzURL, cfg.Timeout)
			report.Stats.RequestsTotal += diagnostic.Requests
			report.Stats.WorkflowRequests += diagnostic.Requests
			report.Stats.ActiveRequests += diagnostic.Requests
			outcome := diagnostic.Outcome
			detail := diagnostic.Reason
			if runErr != nil {
				outcome = "inconclusive"
				detail = "isolated R8 authorization check unavailable"
			}
			report.ParameterAssessments = append(report.ParameterAssessments, ParameterAssessment{Workflow: def.ID, Method: "POST", URL: r8AuthzURL, Parameter: "dummy_cross_owner_access", Outcome: outcome, Reason: detail})
			if outcome == "bounded_cross_owner_access_verified" {
				report.Findings = append(report.Findings, Finding{Kind: "finding", RuleID: def.ID, VulnerabilityID: "php.broken_object_authorization", Name: "Controlled cross-account authorization violation in owned PHP fixture", Severity: "medium", Status: "confirmed", URL: r8AuthzURL, Evidence: detail, VerifiedEffect: "Alice lab session read Bob synthetic document while matched patched fixture denied the access", ExploitabilityStatus: "bounded_effect_verified", Remediation: "Enforce server-side ownership checks on every protected object access"})
			}
			report.Stats.WorkflowsExecuted++
			continue
		}
		if def.ID == "r8-controlled-session-lifecycle" && len(def.Steps) == 1 && def.Steps[0].Use == "verify.r8_lifecycle_fixture" {
			delete(pendingReservations, "verify.r8_lifecycle_fixture")
			// Never reuse or terminate a scanner-supplied authenticated session.
			reason := ""
			switch {
			case !cfg.Active || !cfg.AuthorizeLab || os.Getenv("VULNORA_R8_LIFECYCLE_APPROVED") != "YES":
				reason = "requires -active -authorize-lab and VULNORA_R8_LIFECYCLE_APPROVED=YES"
			case cfg.Scope != "path" || !r8lifecycle.Eligible(r8FixtureURL):
				reason = "only exact loopback /r8-session-fixture.php target in path scope is permitted"
			case cfg.Cookie != "" || cfg.SessionCookieEnv != "" || cfg.AuthContextsFile != "":
				reason = "existing scanner authentication contexts cannot be used for isolated lifecycle test"
			case cfg.MaxRequests == 0 || report.Stats.RequestsTotal+7 > cfg.MaxRequests || report.Stats.ActiveRequests+7 > workflowActiveLimit:
				reason = "finite remaining request budget of seven required"
			}
			if reason != "" {
				report.Stats.WorkflowsSkipped++
				report.SkippedWorkflows = append(report.SkippedWorkflows, WorkflowSkip{ID: def.ID, Reason: reason})
				continue
			}
			diagnostic, runErr := r8lifecycle.Run(ctx, r8FixtureURL, cfg.Timeout)
			report.Stats.RequestsTotal += diagnostic.Requests
			report.Stats.WorkflowRequests += diagnostic.Requests
			report.Stats.ActiveRequests += diagnostic.Requests
			item := ParameterAssessment{Workflow: def.ID, Method: "POST", URL: r8FixtureURL, Parameter: "session_lifecycle", Outcome: diagnostic.Outcome, Reason: diagnostic.Reason}
			if runErr != nil {
				item.Outcome = "inconclusive"
				item.Reason = "bounded isolated PHP session lifecycle failed"
			}
			report.ParameterAssessments = append(report.ParameterAssessments, item)
			if item.Outcome == "controls_observed" {
				report.Observations = append(report.Observations, Finding{
					Kind: "observation", RuleID: def.ID, Name: def.Name,
					Severity: "info", Status: "observed", URL: r8FixtureURL,
					Evidence: "Disposable PHP session rotation, pre-login cookie replay denial, logout and post-logout replay-denial controls observed; no vulnerability demonstrated",
				})
			}
			report.Stats.WorkflowsExecuted++
			continue
		}
		if def.ForEach == "session_evidence" {
			// The independently verified cookie-dependent access test is the
			// sole allowed source of R8 session evidence. A cookie alone does
			// not satisfy the prerequisite. No new HTTP requests occur here.
			if report.AuthStatus != "authenticated_verified_with_cookie" && report.AuthStatus != "authenticated_verified_with_credentials" {
				report.Stats.WorkflowsSkipped++
				report.SkippedWorkflows = append(report.SkippedWorkflows, WorkflowSkip{
					ID: def.ID, Reason: "no verified cookie-dependent protected-resource access; configure -session-verify-url and -session-verify-marker with authorized session",
				})
				continue
			}
			runCtx := contract.WithSessionEvidence(ctx, contract.SessionEvidence{Verified: true})
			result, execErr := workflow.Execute(runCtx, def, reg, nil)
			if execErr != nil || result == nil {
				report.Stats.WorkflowsSkipped++
				report.SkippedWorkflows = append(report.SkippedWorkflows, WorkflowSkip{
					ID: def.ID, Reason: "session evidence correlation was inconclusive",
				})
				continue
			}
			report.ParameterAssessments = append(report.ParameterAssessments, ParameterAssessment{
				Workflow: def.ID, Method: "GET", URL: func() string {
					if sessionVerifyTarget != nil {
						return sessionVerifyTarget.String()
					}
					return target.ResolveReference(&url.URL{Path: "index.php", RawQuery: "page=upload-file.php"}).String()
				}(), Outcome: "applicability_observed",
				Reason: "cookie-dependent access demonstrated against configured protected resource; no session vulnerability or exploitability established",
			})
			report.Stats.WorkflowsExecuted++
			continue
		}
		// Real-application R3: discover upload forms automatically, but require
		// exact form-level write approval. Never assume fixture paths, delete
		// target-side files, or promote an upload response into PHP execution.
		if def.ForEach == "form_surface" && len(def.Steps) == 1 && def.Steps[0].Use == "verify.r3_application_upload" {
			r3Skip := func(reason string) {
				report.Stats.WorkflowsSkipped++
				report.SkippedWorkflows = append(report.SkippedWorkflows, WorkflowSkip{ID: def.ID, Reason: reason})
			}
			if !cfg.Active || !cfg.AuthorizeLab || cfg.R3ControlFile == "" || cfg.MaxRequests == 0 {
				r3Skip("R3 application upload requires -active -authorize-lab, finite budget and exact -r3-control-file approval")
				continue
			}
			if cfg.AuthContextsFile != "" {
				r3Skip("R3 application upload needs a single explicitly supplied session, not multiple authentication contexts")
				continue
			}
			r3Raw, r3ReadErr := os.ReadFile(cfg.R3ControlFile)
			if r3ReadErr != nil {
				r3Skip("R3 application approval file unavailable")
				continue
			}
			r3Approval, r3Err := r3application.Parse(r3Raw)
			if r3Err != nil || r3Approval.Mode != r3application.Mode {
				r3Skip("R3 application workflow requires a separate mode=application approval file")
				continue
			}
			if r3Err = r3Approval.Validate(target.String()); r3Err != nil {
				r3Skip("R3 application approval invalid, unapproved, or outside target origin/path scope")
				continue
			}
			r3Action, _ := url.Parse(r3Approval.ActionURL)
			if !inScope(r3Action) {
				r3Skip("R3 application upload action outside scanner scope")
				continue
			}
			if r3Approval.RetrievalURLTemplate != "" {
				r3Retrieval, _ := url.Parse(strings.Replace(r3Approval.RetrievalURLTemplate, "{filename}", "vulnora-example.txt", 1))
				if !inScope(r3Retrieval) || riskyAction(r3Retrieval.String()) {
					r3Skip("R3 application retrieval URL must be an approved read-only endpoint in scanner scope")
					continue
				}
			}
			r3FormFound := false
			for _, r3Form := range report.Forms {
				if r3Form.Action != r3Approval.ActionURL || !strings.EqualFold(r3Form.Method, "POST") || !strings.EqualFold(r3Form.Enctype, "multipart/form-data") {
					continue
				}
				for _, r3Field := range r3Form.Controls {
					if r3Field.Name == r3Approval.Parameter && r3Field.Type == "file" && !r3Field.Disabled {
						r3FormFound = true
						break
					}
				}
				if r3FormFound {
					break
				}
			}
			if !r3FormFound {
				r3Skip("approved multipart action and file input not found in automatically discovered forms")
				continue
			}
			r3Needed := r3Approval.PlannedRequests()
			if report.Stats.RequestsTotal+r3Needed > cfg.MaxRequests || report.Stats.ActiveRequests+r3Needed > workflowActiveLimit {
				r3Skip("R3 application upload exceeds remaining global or active request budget")
				continue
			}
			r3Cookie := cfg.Cookie
			if r3Cookie == "" && cfg.SessionCookieEnv != "" {
				r3Cookie = os.Getenv(cfg.SessionCookieEnv)
				if r3Cookie == "" {
					r3Skip("named authentication cookie environment variable unavailable")
					continue
				}
			}
			r3Evidence := r3application.Execute(ctx, client, r3Approval, r3Cookie, func(method string) {
				report.Stats.RequestsTotal++
				report.Stats.ActiveRequests++
				report.Stats.WorkflowRequests++
				if method == "GET" {
					report.Stats.WorkflowHTTPGets++
				}
			})
			report.ParameterAssessments = append(report.ParameterAssessments, ParameterAssessment{
				Workflow: def.ID, Method: "POST", URL: r3Approval.ActionURL,
				Parameter: r3Approval.Parameter, Outcome: r3Evidence.Outcome, Reason: r3Evidence.Reason,
			})
			if r3Evidence.RetrievalObserved {
				report.Observations = append(report.Observations, Finding{
					Kind: "observation", RuleID: def.ID,
					Name:     "Authorized inert upload retrieved at approved application URL",
					Severity: "info", Status: "observed", URL: r3Approval.ActionURL,
					Evidence:       "Fresh per-scan marker was returned by the exact approved retrieval endpoint; no server-side execution attempted",
					VerifiedEffect: "Harmless uploaded marker retrievable under the approved test context; not evidence of executable upload",
				})
			} else if r3Evidence.Outcome == "upload_acceptance_observed" || r3Evidence.Outcome == "upload_response_observed" {
				report.Observations = append(report.Observations, Finding{
					Kind: "observation", RuleID: def.ID,
					Name:     "Authorized multipart upload response observed",
					Severity: "info", Status: "observed", URL: r3Approval.ActionURL,
					Evidence: "Bounded inert multipart HTTP response; storage, retrieval and PHP execution not established",
				})
			}
			if r3Approval.PHPExtensionControl {
				r3ExtensionOutcome := "inconclusive"
				if r3Evidence.PHPExtensionAccepted {
					r3ExtensionOutcome = "php_extension_response_accepted"
				}
				if r3Evidence.PHPExtensionRejected {
					r3ExtensionOutcome = "php_extension_response_rejected"
				}
				report.ParameterAssessments = append(report.ParameterAssessments, ParameterAssessment{
					Workflow: def.ID, Method: "POST", URL: r3Approval.ActionURL,
					Parameter: "php_extension_control", Outcome: r3ExtensionOutcome,
					Reason: "Plain-text .php extension control only; never assumes script execution or unrestricted upload",
				})
				if r3Evidence.PHPExtensionAccepted {
					report.Observations = append(report.Observations, Finding{
						Kind: "observation", RuleID: def.ID,
						Name:     "Plain-text PHP-extension upload response accepted",
						Severity: "info", Status: "observed", URL: r3Approval.ActionURL,
						Evidence: "The application returned an approved acceptance marker for inert plain-text .php test input; script execution not tested",
					})
				}
			}
			for _, extResult := range r3Evidence.ExtensionResults {
				report.ParameterAssessments = append(report.ParameterAssessments, ParameterAssessment{
					Workflow: def.ID, Method: "POST", URL: r3Approval.ActionURL,
					Parameter: r3Approval.Parameter + " (" + extResult.Extension + ")",
					Outcome:   extResult.Outcome,
					Reason:    fmt.Sprintf("HTTP %d; profile: %s; declared policy: %s; comparison: %s; %s", extResult.HTTPStatus, extResult.Profile, extResult.Expected, extResult.Comparison, extResult.Reason),
				})
				if extResult.Comparison == "unexpected_acceptance_review" {
					report.Findings = append(report.Findings, Finding{
						Kind: "potential", RuleID: def.ID,
						Name:     "Potential upload extension-policy mismatch (" + extResult.Extension + ")",
						Severity: "info", Status: "potential", URL: r3Approval.ActionURL,
						Parameter:           r3Approval.Parameter,
						Evidence:            "Inert " + extResult.Profile + " file with extension " + extResult.Extension + " received an approved acceptance marker and its unique filename echo, despite an operator-declared rejection expectation. The application's stated extension policy and stored-file behavior remain unverified.",
						CVSSNotScoredReason: "No independently verified file retrieval, code execution, or security impact; operator expectation alone is not proof of a vulnerability.",
						Remediation:         "Verify intended extension allowlist; reject disallowed types by server-side checks and store uploads outside executable paths.",
					})
				}
			}
			report.Stats.WorkflowsExecuted++
			continue
		}

		if def.ForEach == "form_surface" && len(def.Steps) == 1 && def.Steps[0].Use == "verify.generic_upload_policy_controls" {
			skip := func(reason string) {
				report.Stats.WorkflowsSkipped++
				report.SkippedWorkflows = append(report.SkippedWorkflows, WorkflowSkip{ID: def.ID, Reason: reason})
			}
			if cfg.R3ControlFile == "" || !cfg.Active || !cfg.AuthorizeLab || cfg.Scope != "path" || target.Scheme != "http" || (target.Hostname() != "127.0.0.1" && target.Hostname() != "::1") || cfg.MaxRequests == 0 {
				skip("R3 generic upload requires exact loopback path, -active -authorize-lab, finite -max-requests and -r3-control-file")
				continue
			}
			var approval struct {
				ActionURL           string `json:"action_url"`
				Parameter           string `json:"parameter"`
				AcceptMarker        string `json:"accept_marker"`
				RejectMarker        string `json:"reject_marker"`
				RetrievalURL        string `json:"retrieval_url"`
				RetrievalMarker     string `json:"retrieval_marker"`
				PHPExtensionControl bool   `json:"php_extension_control"`
				ExecutionControl    bool   `json:"execution_control"`
				ExecutionURL        string `json:"execution_url"`
				ExecutionMarker     string `json:"execution_marker"`
			}
			raw, readErr := os.ReadFile(cfg.R3ControlFile)
			if readErr != nil || json.Unmarshal(bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf}), &approval) != nil || len(approval.AcceptMarker) < 8 || len(approval.RejectMarker) < 8 || approval.AcceptMarker == approval.RejectMarker || len(approval.AcceptMarker) > 128 || len(approval.RejectMarker) > 128 {
				skip("invalid R3 local approval JSON or proof markers")
				continue
			}
			approvedURL, parseErr := url.Parse(approval.ActionURL)
			if parseErr != nil || approvedURL == nil || !inScope(approvedURL) || approvedURL.Scheme != "http" || approvedURL.Host != target.Host || approvedURL.User != nil || approvedURL.RawQuery != "" || riskyParameter(approval.Parameter) || approval.Parameter == "" {
				skip("R3 approved upload action outside exact safe loopback scope")
				continue
			}
			// Optional third control: an exact, same-origin read-only retrieval URL.
			// Neither an upload response nor a discovered href can authorize it.
			requested := 2
			if approval.RetrievalURL != "" || approval.RetrievalMarker != "" {
				retrieval, parseErr := url.Parse(approval.RetrievalURL)
				if parseErr != nil || retrieval == nil || approval.RetrievalURL == approval.ActionURL || retrieval.Scheme != "http" || retrieval.Host != target.Host || retrieval.User != nil || retrieval.RawQuery != "" || retrieval.Fragment != "" || !inScope(retrieval) || riskyAction(approval.RetrievalURL) || len(approval.RetrievalMarker) < 8 || len(approval.RetrievalMarker) > 128 || approval.RetrievalMarker == approval.AcceptMarker || approval.RetrievalMarker == approval.RejectMarker {
					skip("R3 read-only retrieval control requires separate exact in-scope loopback approval and non-secret marker")
					continue
				}
				requested = 4
			}
			if approval.PHPExtensionControl {
				requested++
			}
			matched := false
			for _, form := range report.Forms {
				if form.Action != approval.ActionURL || !strings.EqualFold(form.Method, "POST") || !strings.EqualFold(form.Enctype, "multipart/form-data") {
					continue
				}
				fileInput := false
				for _, control := range form.Controls {
					if control.Name == approval.Parameter && control.Type == "file" && !control.Disabled {
						fileInput = true
					}
				}
				if !fileInput {
					continue
				}
				if report.Stats.ActiveRequests+requested > workflowActiveLimit || report.Stats.RequestsTotal+requested > cfg.MaxRequests {
					break
				}
				matched = true
				used := 0
				r3Fetch := func(c context.Context, spec contract.Request) (contract.Response, error) {
					if approval.RetrievalURL != "" && ((used == 0 && spec.Purpose == "r3_lab_upload_baseline_control") || (used == requested-1 && spec.Purpose == "r3_lab_upload_retrieval_control")) && spec.Method == "GET" && spec.URL == approval.RetrievalURL && spec.Body == "" && spec.Header == "" && spec.HeaderValue == "" {
						// The third request is read-only and exact-match authorized.
						used++
						report.Stats.ActiveRequests++
						report.Stats.RequestsTotal++
						report.Stats.WorkflowRequests++
						report.Stats.WorkflowHTTPGets++
						req, e := http.NewRequestWithContext(c, "GET", spec.URL, nil)
						if e != nil {
							return contract.Response{}, e
						}
						req.Header.Set("User-Agent", "vulnora/0.13 (authorized security assessment)")
						if cfg.Cookie != "" {
							req.Header.Set("Cookie", cfg.Cookie)
						}
						safeClient := *client
						safeClient.Jar = nil
						safeClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
						response, e := safeClient.Do(req)
						if e != nil {
							return contract.Response{}, e
						}
						defer response.Body.Close()
						body, e := io.ReadAll(io.LimitReader(response.Body, min(cfg.MaxBytes, int64(1024*1024))))
						if e != nil {
							return contract.Response{}, e
						}
						return contract.Response{URL: spec.URL, Method: "GET", Status: response.StatusCode, Headers: response.Header.Clone(), Body: string(body)}, nil
					}
					if (approval.RetrievalURL != "" && (used < 1 || used >= requested-1)) || (approval.RetrievalURL == "" && used >= requested) || spec.Method != "POST" || spec.URL != approval.ActionURL || spec.Purpose != "r3_lab_upload_policy_control" || spec.Header != "Content-Type" || len(spec.Body) > 4096 {
						return contract.Response{}, errors.New("R3 request rejected by fixed policy")
					}
					mediatype, params, e := mime.ParseMediaType(spec.HeaderValue)
					if e != nil || mediatype != "multipart/form-data" || params["boundary"] == "" {
						return contract.Response{}, errors.New("R3 multipart header rejected")
					}
					reader := multipart.NewReader(strings.NewReader(spec.Body), params["boundary"])
					part, e := reader.NextPart()
					if e != nil || part.FormName() != approval.Parameter {
						return contract.Response{}, errors.New("R3 upload field rejected")
					}
					wantName, wantData := "vulnora-r3-allowed.txt", "VULNORA_R3_INERT_ALLOWED\n"
					postIndex := used
					if approval.RetrievalURL != "" {
						postIndex--
					}
					if postIndex == 1 {
						wantName, wantData = "vulnora-r3-disallowed.invalid", "VULNORA_R3_INERT_DISALLOWED\n"
					} else if postIndex == 2 && approval.PHPExtensionControl {
						wantName, wantData = "vulnora-r3-denied.php", "VULNORA_R3_INERT_PHP_EXTENSION_TEST\n"
					}
					content, e := io.ReadAll(io.LimitReader(part, 100))
					if e != nil || part.FileName() != wantName || string(content) != wantData {
						return contract.Response{}, errors.New("R3 upload content rejected")
					}
					extra, e := reader.NextPart()
					if e != io.EOF || extra != nil {
						return contract.Response{}, errors.New("R3 extra multipart field rejected")
					}
					used++
					report.Stats.ActiveRequests++
					report.Stats.RequestsTotal++
					report.Stats.WorkflowRequests++
					req, e := http.NewRequestWithContext(c, "POST", spec.URL, strings.NewReader(spec.Body))
					if e != nil {
						return contract.Response{}, e
					}
					req.Header.Set("Content-Type", spec.HeaderValue)
					req.Header.Set("User-Agent", "vulnora/0.13 (authorized security assessment)")
					if cfg.Cookie != "" {
						req.Header.Set("Cookie", cfg.Cookie)
					}
					safeClient := *client
					safeClient.Jar = nil
					safeClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
					response, e := safeClient.Do(req)
					if e != nil {
						return contract.Response{}, e
					}
					defer response.Body.Close()
					body, e := io.ReadAll(io.LimitReader(response.Body, min(cfg.MaxBytes, int64(1024*1024))))
					if e != nil {
						return contract.Response{}, e
					}
					return contract.Response{URL: spec.URL, Method: "POST", Status: response.StatusCode, Headers: response.Header.Clone(), Body: string(body)}, nil
				}
				var diag contract.ValidationDiagnostic
				runCtx := contract.WithValidationSink(ctx, func(d contract.ValidationDiagnostic) { diag = d })
				runCtx = contract.WithR3UploadSettings(runCtx, contract.R3UploadSettings{URL: approval.ActionURL, Parameter: approval.Parameter, AcceptMarker: approval.AcceptMarker, RejectMarker: approval.RejectMarker, RetrievalURL: approval.RetrievalURL, RetrievalMarker: approval.RetrievalMarker, PHPExtensionControl: approval.PHPExtensionControl})
				runCtx = contract.WithRequestFetch(runCtx, r3Fetch)
				_, execErr := workflow.Execute(runCtx, def, reg, nil)
				outcome, reason := diag.Outcome, diag.Reason
				if execErr != nil || outcome == "" {
					outcome = "inconclusive"
					reason = "R3 controlled inert multipart verification incomplete"
				}
				report.ParameterAssessments = append(report.ParameterAssessments, ParameterAssessment{Workflow: def.ID, Method: "POST", URL: approval.ActionURL, Parameter: approval.Parameter, Outcome: outcome, Reason: reason})
				if outcome == "retrieval_observed" || outcome == "retrieval_and_php_extension_denied" {
					report.Observations = append(report.Observations, Finding{
						Kind: "observation", RuleID: def.ID, Name: "Controlled inert upload publicly retrievable",
						Severity: "medium", Status: "observed", URL: approval.ActionURL,
						Evidence:       "Approved inert text upload was absent before POST and retrievable by exact approved URL afterwards; no script execution tested",
						VerifiedEffect: "Owned loopback fixture: inert upload became publicly retrievable; no executable upload or server-side code execution established",
					})
				}
				// Execution evidence is a separate, opt-in fixed-script control.
				// It never upgrades the inert-upload observation or implies
				// arbitrary code execution against non-fixture targets.
				if approval.ExecutionControl {
					if report.Stats.ActiveRequests+3 <= workflowActiveLimit && report.Stats.RequestsTotal+3 <= cfg.MaxRequests {
						proof := verifyR3FixedExecution(ctx, client, approval.ActionURL, approval.ExecutionURL, approval.ExecutionMarker, cfg.Timeout,
							func() {
								report.Stats.ActiveRequests++
								report.Stats.RequestsTotal++
								report.Stats.WorkflowRequests++
								report.Stats.WorkflowHTTPGets++
							},
							func() { report.Stats.ActiveRequests++; report.Stats.RequestsTotal++; report.Stats.WorkflowRequests++ })
						report.ParameterAssessments = append(report.ParameterAssessments, ParameterAssessment{Workflow: def.ID, Method: "POST", URL: approval.ActionURL, Parameter: "fixed_php_execution_control", Outcome: proof.Outcome, Reason: proof.Reason})
						if proof.Outcome == "fixed_script_execution_observed" {
							report.Findings = append(report.Findings, Finding{Kind: "finding", RuleID: def.ID, VulnerabilityID: "php.executable_upload", Name: "Controlled PHP upload execution verified", Severity: "medium", Status: "confirmed", URL: approval.ActionURL,
								Evidence:             "Exact approved loopback PHP script was absent before upload, uploaded via the approved form, and returned the fixed execution marker rather than its source; control cannot establish arbitrary command execution",
								VerifiedEffect:       "Owned isolated PHP lab executed the fixed uploaded PHP script; not proof of arbitrary payloads or non-lab exploitation",
								ExploitabilityStatus: "bounded_effect_verified",
								Remediation:          "Disallow executable upload types, store uploads outside executable web roots and enforce server-side validation"})
						}
					} else {
						report.ParameterAssessments = append(report.ParameterAssessments, ParameterAssessment{Workflow: def.ID, Method: "POST", URL: approval.ActionURL, Parameter: "fixed_php_execution_control", Outcome: "not_assessed", Reason: "three-request execution proof exceeds active or total budget"})
					}
				}
				break
			}
			if matched {
				report.Stats.WorkflowsExecuted++
			} else {
				skip("no matching approved discovered file-upload POST form or insufficient active budget")
			}
			continue
		}
		if def.ForEach == "form_surface" && len(def.Steps) == 1 && def.Steps[0].Use == "verify.php_serialized_post_controls" {
			if cfg.R4ControlFile == "" || !cfg.Active || !cfg.AuthorizeLab || target.Scheme != "http" || (target.Hostname() != "127.0.0.1" && target.Hostname() != "::1") {
				report.Stats.WorkflowsSkipped++
				report.SkippedWorkflows = append(report.SkippedWorkflows, WorkflowSkip{ID: def.ID, Reason: "R4 bounded POST requires exact loopback lab, -active -authorize-lab and -r4-control-file"})
				continue
			}
			var approval struct {
				ActionURL    string `json:"action_url"`
				Parameter    string `json:"parameter"`
				ObjectMarker string `json:"object_marker"`
				ScalarMarker string `json:"scalar_marker"`
			}
			raw, e := os.ReadFile(cfg.R4ControlFile)
			if e != nil || json.Unmarshal(bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf}), &approval) != nil || len(approval.ObjectMarker) < 8 || len(approval.ScalarMarker) < 8 || approval.ObjectMarker == approval.ScalarMarker || len(approval.ObjectMarker) > 128 || len(approval.ScalarMarker) > 128 {
				report.Stats.WorkflowsSkipped++
				report.SkippedWorkflows = append(report.SkippedWorkflows, WorkflowSkip{ID: def.ID, Reason: "invalid local R4 approval file or non-secret proof markers"})
				continue
			}
			approvedURL, e := url.Parse(approval.ActionURL)
			if e != nil || approvedURL == nil || !inScope(approvedURL) || approvedURL.Scheme != "http" || approvedURL.Host != target.Host || approvedURL.User != nil || approvedURL.RawQuery != "" || riskyAction(approval.ActionURL) || riskyParameter(approval.Parameter) || approval.Parameter == "" {
				report.Stats.WorkflowsSkipped++
				report.SkippedWorkflows = append(report.SkippedWorkflows, WorkflowSkip{ID: def.ID, Reason: "R4 approved POST action outside exact safe loopback scope"})
				continue
			}
			executed := false
			for _, form := range report.Forms {
				if form.Action != approval.ActionURL || !strings.EqualFold(form.Method, "POST") || !strings.EqualFold(form.Enctype, "application/x-www-form-urlencoded") {
					continue
				}
				hasInput := false
				for _, control := range form.Controls {
					if control.Name == approval.Parameter && control.Role == "testable_input" && !control.Disabled {
						hasInput = true
					}
				}
				if !hasInput {
					continue
				}
				if report.Stats.ActiveRequests+3 > workflowActiveLimit || cfg.MaxRequests > 0 && report.Stats.RequestsTotal+3 > cfg.MaxRequests {
					break
				}
				executed = true
				used := 0
				r4Fetch := func(c context.Context, spec contract.Request) (contract.Response, error) {
					if used >= 3 || spec.Method != "POST" || spec.URL != approval.ActionURL || spec.Purpose != "r4_lab_serialized_control" || spec.Header != "Content-Type" || spec.HeaderValue != "application/x-www-form-urlencoded" || len(spec.Body) > 512 {
						return contract.Response{}, errors.New("R4 request rejected by fixed control policy")
					}
					values, e := url.ParseQuery(spec.Body)
					if e != nil || len(values) != 1 || len(values[approval.Parameter]) != 1 {
						return contract.Response{}, errors.New("R4 control parameters invalid")
					}
					v := values.Get(approval.Parameter)
					if v != `O:16:"VulnoraLabCanary":0:{}` && v != `s:4:"safe";` && v != "VULNORA_MALFORMED_CONTROL" {
						return contract.Response{}, errors.New("R4 unapproved control value")
					}
					used++
					report.Stats.ActiveRequests++
					report.Stats.RequestsTotal++
					report.Stats.WorkflowRequests++
					req, e := http.NewRequestWithContext(c, "POST", spec.URL, strings.NewReader(spec.Body))
					if e != nil {
						return contract.Response{}, e
					}
					req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
					req.Header.Set("User-Agent", "vulnora/0.13 (authorized security assessment)")
					if cfg.Cookie != "" {
						req.Header.Set("Cookie", cfg.Cookie)
					}
					safeClient := *client
					safeClient.Jar = nil
					safeClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
					res, e := safeClient.Do(req)
					if e != nil {
						return contract.Response{}, e
					}
					defer res.Body.Close()
					content, e := io.ReadAll(io.LimitReader(res.Body, min(cfg.MaxBytes, int64(1024*1024))))
					if e != nil {
						return contract.Response{}, e
					}
					return contract.Response{URL: spec.URL, Method: "POST", Status: res.StatusCode, Headers: res.Header.Clone(), Body: string(content)}, nil
				}
				var diag contract.ValidationDiagnostic
				runCtx := contract.WithValidationSink(ctx, func(d contract.ValidationDiagnostic) { diag = d })
				runCtx = contract.WithR4PostSettings(runCtx, contract.R4PostSettings{URL: approval.ActionURL, Parameter: approval.Parameter, ObjectMarker: approval.ObjectMarker, ScalarMarker: approval.ScalarMarker})
				runCtx = contract.WithRequestFetch(runCtx, r4Fetch)
				_, err := workflow.Execute(runCtx, def, reg, nil)
				outcome := diag.Outcome
				reason := diag.Reason
				if err != nil || outcome == "" {
					outcome = "inconclusive"
					reason = "R4 controlled POST verification incomplete"
				}
				report.ParameterAssessments = append(report.ParameterAssessments, ParameterAssessment{Workflow: def.ID, Method: "POST", URL: approval.ActionURL, Parameter: approval.Parameter, Outcome: outcome, Reason: reason})
				if outcome == "retrieval_observed" || outcome == "retrieval_and_php_extension_denied" {
					report.Observations = append(report.Observations, Finding{
						Kind: "observation", RuleID: def.ID, Name: "Controlled inert upload publicly retrievable",
						Severity: "medium", Status: "observed", URL: approval.ActionURL,
						Evidence:       "Approved inert text upload was absent before POST and retrievable by exact approved URL afterwards; no script execution tested",
						VerifiedEffect: "Owned loopback fixture: inert upload became publicly retrievable; no executable upload or server-side code execution established",
					})
				}
				break
			}
			if executed {
				report.Stats.WorkflowsExecuted++
			} else {
				report.Stats.WorkflowsSkipped++
				report.SkippedWorkflows = append(report.SkippedWorkflows, WorkflowSkip{ID: def.ID, Reason: "no approved discovered serialized POST control or insufficient active budget"})
			}
			continue
		}
		if def.ForEach == "form_surface" {
			// Read-only form metadata inspection. Never submit forms and never
			// turn a discovered form surface into a vulnerability finding.
			matched := 0
			for _, form := range report.Forms {
				action, parseErr := url.Parse(form.Action)
				if parseErr != nil || !inScope(action) {
					continue
				}
				controls := make([]contract.FormSurfaceControl, 0, len(form.Controls))
				for _, c := range form.Controls {
					controls = append(controls, contract.FormSurfaceControl{Name: c.Name, Type: c.Type, Role: c.Role})
				}
				runCtx := contract.WithFormSurface(ctx, contract.FormSurface{Method: form.Method, Enctype: form.Enctype, Controls: controls})
				result, execErr := workflow.Execute(runCtx, def, reg, nil)
				if execErr != nil {
					report.Errors = append(report.Errors, "workflow "+def.ID+": form surface assessment failed")
					continue
				}
				if result == nil {
					continue
				}
				matched++
				report.ParameterAssessments = append(report.ParameterAssessments, ParameterAssessment{
					Workflow: def.ID, Method: form.Method, URL: form.Action, Outcome: "applicability_observed",
					Reason: "read-only form surface observed; vulnerability existence and exploitability not tested",
				})
			}
			if matched == 0 {
				report.Stats.WorkflowsSkipped++
				report.SkippedWorkflows = append(report.SkippedWorkflows, WorkflowSkip{ID: def.ID, Reason: "no matching discovered in-scope form surface; source/reachability not verified"})
			} else {
				report.Stats.WorkflowsExecuted++
			}
			continue
		}
		if def.ForEach == "post_form" {
			// Only an explicitly configured, operator-approved read-only form
			// on the exact target page is eligible. No autonomous POST crawling.
			if !cfg.Active {
				report.Stats.WorkflowsSkipped++
				report.SkippedWorkflows = append(report.SkippedWorkflows, WorkflowSkip{ID: def.ID, Reason: "requires -active and a POST form explicitly approved as read-only"})
				continue
			}
			matched := 0
			for _, form := range report.Forms {
				if form.Method != "POST" || riskyAction(form.Action) || stateChangingQuery(form.Action) {
					continue
				}
				action, err := url.Parse(form.Action)
				if err != nil || !inScope(action) {
					continue
				}
				settings, approved := matchedSQLForm(form.Action, sqlForms)
				if !approved || settings.method != "POST" || !settings.postReadOnly || settings.testParameter == "" {
					continue
				}
				var selected bool
				for _, c := range form.Controls {
					if c.Name == settings.testParameter && (c.Role == "testable_input" || (c.Role == "choice_input" && c.Type == "select")) && !c.Disabled && !riskyParameter(c.Name) {
						selected = true
					}
				}
				if !selected || strings.ToLower(form.Enctype) != "application/x-www-form-urlencoded" {
					continue
				}
				matched++
				item := ParameterAssessment{Workflow: def.ID, Method: "POST", URL: form.Action, Parameter: settings.testParameter, ConfiguredFormFields: []string{}, Outcome: "inconclusive"}
				for name := range settings.fields {
					item.ConfiguredFormFields = append(item.ConfiguredFormFields, name)
				}
				sort.Strings(item.ConfiguredFormFields)
				for _, c := range form.Controls {
					if c.Name == settings.testParameter || c.Disabled {
						continue
					}
					if (c.Required || c.Role == "sensitive_input") && settings.fields[c.Name] == "" {
						item.FormContextLimitations = append(item.FormContextLimitations, "required form field "+c.Name+" not configured")
					}
				}
				if len(item.FormContextLimitations) != 0 {
					item.Reason = "required POST form context not configured"
					report.ParameterAssessments = append(report.ParameterAssessments, item)
					continue
				}
				// Six POSTs: initial baseline, repeat baseline, two true and two false controls.
				if report.Stats.ActiveRequests+6 > workflowActiveLimit || cfg.MaxRequests > 0 && report.Stats.RequestsTotal+6 > cfg.MaxRequests {
					item.Outcome = "skipped"
					item.Reason = "insufficient POST request budget"
					report.ParameterAssessments = append(report.ParameterAssessments, item)
					continue
				}
				scoped := func(c context.Context, raw string) (workflow.Response, error) {
					u := resolveWorkflowPath(raw)
					if u == nil || !inScope(u) || stateChangingQuery(u.String()) {
						return workflow.Response{}, errors.New("POST workflow page outside scope")
					}
					r, ok := fetch(u.String())
					if !ok {
						return workflow.Response{}, errors.New("approved POST form page unavailable")
					}
					return workflow.Response{URL: r.URL, Method: "GET", Status: r.StatusCode, Headers: r.Header, Body: r.Body}, nil
				}
				postRequests := 0
				requestPost := func(c context.Context, r contract.Request) (contract.Response, error) {
					if r.Method != "POST" || r.Purpose != "sql_post_read_only" || r.Header != "Content-Type" || r.HeaderValue != "application/x-www-form-urlencoded" || r.URL != form.Action || len(r.Body) > 4096 || postRequests >= 6 {
						return contract.Response{}, errors.New("POST request violates approved read-only form policy")
					}
					u, e := url.Parse(r.URL)
					if e != nil || !inScope(u) || stateChangingQuery(r.URL) || riskyAction(r.URL) || report.Stats.ActiveRequests >= workflowActiveLimit {
						return contract.Response{}, errors.New("POST request outside scope or exhausted budget")
					}
					postRequests++
					report.Stats.ActiveRequests++
					report.Stats.SQLControlPosts++
					report.Stats.WorkflowRequests++
					request, e := http.NewRequestWithContext(c, http.MethodPost, r.URL, strings.NewReader(r.Body))
					if e != nil {
						return contract.Response{}, errors.New("POST request construction failed")
					}
					request.Header.Set("User-Agent", "vulnora/0.68 (authorized security assessment)")
					request.Header.Set("Content-Type", r.HeaderValue)
					if cfg.Cookie != "" {
						request.Header.Set("Cookie", cfg.Cookie)
					}
					// Do not follow POST redirects. A redirect could change the
					// endpoint, method or security context of the verification.
					noRedirect := *client
					noRedirect.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
					res, e := noRedirect.Do(request)
					if e != nil {
						return contract.Response{}, errors.New("POST request failed; sensitive details suppressed")
					}
					defer res.Body.Close()
					if !inScope(res.Request.URL) {
						return contract.Response{}, errors.New("POST response outside scope")
					}
					data, e := io.ReadAll(io.LimitReader(res.Body, cfg.MaxBytes))
					if e != nil {
						return contract.Response{}, errors.New("POST response read failed")
					}
					return contract.Response{URL: res.Request.URL.String(), Method: "POST", Status: res.StatusCode, Headers: res.Header.Clone(), Body: string(data)}, nil
				}
				runCtx := contract.WithRequestFetch(ctx, requestPost)
				runCtx = contract.WithSQLPOSTSettings(runCtx, contract.SQLPOSTSettings{Action: form.Action, Page: form.Page, Parameter: settings.testParameter, Baseline: settings.baselineValue, Marker: settings.marker, DenyMarker: settings.denyMarker, ControlStyle: settings.controlStyle, Fields: settings.fields})
				runCtx = contract.WithSQLGETSink(runCtx, func(d contract.SQLGETDiagnostics) {
					item.Evidence = &d
					item.Reason = d.Reason
					item.BaselineMarkerMatched = d.BaselineMarkerMatched
				})
				result, e := workflow.ExecuteBound(runCtx, def, reg, scoped, workflow.Bindings{Candidate: form.Page, Parameter: settings.testParameter})
				if e != nil {
					item.Outcome = "inconclusive"
					if item.Reason == "" {
						item.Reason = "POST workflow execution failed"
					}
					report.Errors = append(report.Errors, "workflow "+def.ID+": POST assessment failed (sensitive details suppressed)")
				} else if result != nil {
					item.Outcome = "observed"
					recordWorkflowFinding(result, form.Action)
				} else if item.Evidence != nil {
					item.Outcome = item.Evidence.Outcome
				} else {
					item.Outcome = "inconclusive"
					item.Reason = "POST assessment produced no diagnostics"
				}
				report.ParameterAssessments = append(report.ParameterAssessments, item)
				if matched >= 2 {
					break
				}
			}
			if matched == 0 {
				report.Stats.WorkflowsSkipped++
				report.SkippedWorkflows = append(report.SkippedWorkflows, WorkflowSkip{ID: def.ID, Reason: "no eligible read-only POST form with explicit local configuration on target page"})
			} else {
				report.Stats.WorkflowsExecuted++
			}
			continue
		}
		if def.ForEach == "get_parameter" {
			genericSQL := def.IsBoundedSQLGET()
			candidates := map[string]map[string]bool{}
			for raw, names := range endpoints {
				// Discovered GET inputs are eligible only when the workflow explicitly
				// selects their parameter name (or the conservative legacy SQL list).
				// Navigation/routing parameters and state-changing actions remain excluded.
				if genericSQL && (riskyAction(raw) || stateChangingQuery(raw)) {
					continue
				}
				if !candidatePathAllowed(def, raw) {
					continue
				}
				for name := range names {
					if genericSQL && !eligibleGETCandidate(def, name) {
						continue
					}
					if !genericSQL && def.CandidateParameters != "" && !eligibleGETCandidate(def, name) {
						continue
					}
					addProbeInput(candidates, raw, name)
				}
			}
			for _, form := range report.Forms {
				if strings.EqualFold(form.Method, "POST") {
					if genericSQL {
						// SQL GET must not create a spurious assessment for POST form fields.
						// POST testing remains a separately authorized workflow.
						continue
					}
					for _, name := range form.Fields {
						report.ParameterAssessments = append(report.ParameterAssessments, ParameterAssessment{Workflow: def.ID, Method: "POST", URL: form.Action, Parameter: name, Outcome: "skipped", Reason: "POST form requires a separately approved generic SQL POST workflow"})
					}
					continue
				}
				if !strings.EqualFold(form.Method, "GET") {
					continue
				}
				if genericSQL {
					// Only text-like fields identified by form discovery can be assessed.
					for _, control := range form.Controls {
						if control.Role != "testable_input" || riskyParameter(control.Name) || !eligibleGETCandidate(def, control.Name) {
							continue
						}
						if !candidatePathAllowed(def, form.Action) {
							continue
						}
						u, err := url.Parse(form.Action)
						if err != nil || !inScope(u) {
							continue
						}
						q := u.Query()
						if !q.Has(control.Name) {
							q.Set(control.Name, "1")
						}
						u.RawQuery = q.Encode()
						addProbeInput(candidates, u.String(), control.Name)
					}
				} else {
					for _, name := range form.Fields {
						addProbeInput(candidates, form.Action, name)
					}
				}
			}
			// Canonicalize before probing. A field discovered in a GET form and
			// in a URL denotes the same (origin, path, parameter) target.
			// Keep a discovered URL containing existing query values when available.
			canonical := map[string]map[string]bool{}
			chosen := map[string]string{}
			for address, names := range candidates {
				u, err := url.Parse(address)
				if err != nil || u == nil {
					continue
				}
				base := *u
				base.RawQuery = ""
				base.Fragment = ""
				key := base.String()
				if canonical[key] == nil {
					canonical[key] = map[string]bool{}
				}
				for name := range names {
					canonical[key][name] = true
					identity := key + "|" + name
					old := chosen[identity]
					if old == "" || (u.RawQuery != "" && !strings.Contains(old, "?")) || (strings.Contains(old, "?") == (u.RawQuery != "") && address < old) {
						chosen[identity] = address
					}
				}
			}
			addresses := make([]string, 0, len(canonical))
			for address := range canonical {
				addresses = append(addresses, address)
			}
			sort.Strings(addresses)
			if !cfg.Active {
				report.Stats.WorkflowsSkipped++
				report.SkippedWorkflows = append(report.SkippedWorkflows, WorkflowSkip{ID: def.ID, Reason: "requires -active for controlled GET probes"})
			}
			// Independent candidate accounting. Never send requests for state-changing URLs.
			attempted := 0
			missingFormContext := 0
			observedTargets := map[string]bool{}
			for _, address := range addresses {
				names := make([]string, 0, len(canonical[address]))
				for name := range canonical[address] {
					names = append(names, name)
				}
				sort.Strings(names)
				for _, name := range names {
					if filter, enabled := cfg.DiscoveryFilters[def.ID]; enabled && !discoveryCandidateMatches(filter, address, name) {
						continue
					}
					candidateURL := chosen[address+"|"+name]
					item := ParameterAssessment{Workflow: def.ID, Method: "GET", URL: candidateURL, Parameter: name}
					boundForm, hasBoundForm := matchedSQLForm(candidateURL, sqlForms)
					if genericSQL && hasBoundForm && boundForm.testParameter == name {
						parsed, _ := url.Parse(candidateURL)
						q := parsed.Query()
						q.Set(name, boundForm.baselineValue)
						parsed.RawQuery = q.Encode()
						candidateURL = parsed.String()
						item.URL = candidateURL
					}
					if genericSQL && hasBoundForm {
						for field := range boundForm.fields {
							item.ConfiguredFormFields = append(item.ConfiguredFormFields, field)
						}
						sort.Strings(item.ConfiguredFormFields)
					}
					if genericSQL {
						// A workflow may explicitly require a verified form or configuration
						// before probing a context-sensitive GET input such as username.
						// URL discovery alone is not evidence that the form baseline is valid.
						formMatched := false
						// Form control values are intentionally not retained by discovery.
						// Surface missing sensitive/required context instead of pretending
						// that a synthetic baseline is equivalent to a valid form submission.
						for _, form := range report.Forms {
							// A GET candidate must only inherit input dependencies from
							// its corresponding GET form. Never infer POST form values.
							if !strings.EqualFold(form.Method, http.MethodGet) {
								continue
							}
							fu, fe := url.Parse(form.Action)
							cu, ce := url.Parse(candidateURL)
							if fe != nil || ce != nil || fu.Scheme != cu.Scheme || fu.Host != cu.Host || fu.Path != cu.Path || fu.Query().Get("page") != cu.Query().Get("page") {
								continue
							}
							fieldMatches := false
							for _, control := range form.Controls {
								if control.Name == name && control.Role == "testable_input" {
									fieldMatches = true
								}
							}
							if !fieldMatches {
								continue
							}
							formMatched = true
							for _, control := range form.Controls {
								if control.Name == name {
									continue
								}
								if control.Role == "sensitive_input" {
									if hasBoundForm {
										if _, ok := boundForm.fields[control.Name]; ok {
											continue
										}
									}
									item.FormContextLimitations = append(item.FormContextLimitations, "sensitive form field "+control.Name+" not provided by discovery")
								}
								if control.Required && control.Role != "sensitive_input" {
									if hasBoundForm {
										if _, ok := boundForm.fields[control.Name]; ok {
											continue
										}
									}
									item.FormContextLimitations = append(item.FormContextLimitations, "required form field "+control.Name+" value not validated")
								}
							}
							break
						}
						if !formMatched && !hasBoundForm && parameterIsListed(def.ContextRequiredParameters, name) {
							item.FormContextLimitations = append(item.FormContextLimitations, "required GET form not discovered and no explicit form configuration supplied")
						}
					}
					u, err := url.Parse(address)
					switch {
					case err != nil || u == nil || !inScope(u):
						item.Outcome = "skipped"
						item.Reason = "outside selected scope"
					case riskyAction(address) || riskyParameter(name):
						item.Outcome = "skipped"
						item.Reason = "safety filter"
					case !cfg.Active:
						item.Outcome = "skipped"
						item.Reason = "requires -active"
					case genericSQL && len(item.FormContextLimitations) > 0:
						// Do not issue SQL controls against an incomplete form
						// baseline. Keep the candidate visible in the report.
						item.Outcome = "not_assessed"
						item.Reason = "required GET form context unavailable; see form_context_limitations"
						missingFormContext++
					case attempted >= 10 || report.Stats.ActiveRequests >= activeLimitBeforeR5() || (genericSQL && (report.Stats.ActiveRequests+5 > activeLimitBeforeR5() || (remainingTotalReservation() > 0 && cfg.MaxRequests > 0 && report.Stats.RequestsTotal+5+remainingTotalReservation() > cfg.MaxRequests))):
						item.Outcome = "skipped"
						item.Reason = "probe budget exhausted"
					default:
						nonce := make([]byte, 8)
						if _, e := rand.Read(nonce); e != nil {
							return Report{}, e
						}
						marker := "VULNORA_SAFE_" + hex.EncodeToString(nonce)
						calls := 0
						scoped := func(c context.Context, path string) (workflow.Response, error) {
							u := resolveWorkflowPath(path)
							if u == nil || !inScope(u) || stateChangingQuery(u.String()) {
								return workflow.Response{}, errors.New("workflow request outside scope or unsafe")
							}
							if calls > 0 {
								if report.Stats.ActiveRequests >= activeLimitBeforeR5() {
									return workflow.Response{}, &contract.SQLControlFailure{Kind: "budget"}
								}
								report.Stats.ActiveRequests++
								if genericSQL {
									report.Stats.SQLControlGets++
								}
							}
							calls++
							before := report.Stats.RequestsTotal
							var r Response
							var ok bool
							if genericSQL {
								// Repeated SQL controls must never come from the crawler cache.
								// Use the same budgeted transport, cookie and scoped redirect policy.
								requestURL := u.String()
								if hasBoundForm {
									privateURL := *u
									query := privateURL.Query()
									for field, value := range boundForm.fields {
										if field != name {
											query.Set(field, value)
										}
									}
									privateURL.RawQuery = query.Encode()
									requestURL = privateURL.String()
								} else {
									// Public FormControl remains value-free.
									// Preserve only a single safe GET submit control.
									privateURL := *u
									query := privateURL.Query()
									for _, form := range report.Forms {
										if form.Method != http.MethodGet ||
											form.safeSubmitName == "" ||
											form.safeSubmitName == name {
											continue
										}
										action, parseErr := url.Parse(form.Action)
										if parseErr != nil ||
											action.Scheme != u.Scheme ||
											!strings.EqualFold(action.Host, u.Host) ||
											action.EscapedPath() != u.EscapedPath() {
											continue
										}

										// Preserve routing context, including PHP page selectors.
										routingMatches := true
										for key, values := range action.Query() {
											if key == name {
												continue
											}
											if len(values) != 1 || query.Get(key) != values[0] {
												routingMatches = false
												break
											}
										}
										if !routingMatches {
											continue
										}

										inputMatches := false
										for _, control := range form.Controls {
											if control.Name == name &&
												control.Role == "testable_input" &&
												!control.Disabled {
												inputMatches = true
												break
											}
										}
										if !inputMatches {
											continue
										}

										if _, present := query[form.safeSubmitName]; !present {
											query.Set(form.safeSubmitName, form.safeSubmitValue)
										}
										break
									}
									privateURL.RawQuery = query.Encode()
									if !stateChangingQuery(privateURL.String()) {
										requestURL = privateURL.String()
									}
								}
								req, reqErr := http.NewRequestWithContext(c, http.MethodGet, requestURL, nil)
								if reqErr != nil {
									return workflow.Response{}, reqErr
								}
								req.Header.Set("User-Agent", "vulnora/0.68 (authorized security assessment)")
								if cfg.Cookie != "" {
									req.Header.Set("Cookie", cfg.Cookie)
								}
								sqlClient := *client
								sqlClient.CheckRedirect = func(*http.Request, []*http.Request) error {
									return http.ErrUseLastResponse
								}
								res, reqErr := sqlClient.Do(req)
								if reqErr != nil {
									return workflow.Response{}, &contract.SQLControlFailure{Kind: "transport"}
								}
								defer res.Body.Close()
								if res.StatusCode >= 300 && res.StatusCode < 400 {
									return workflow.Response{}, &contract.SQLControlFailure{Kind: "redirect", Status: res.StatusCode}
								}
								if res.Request.URL.Scheme != u.Scheme ||
									!strings.EqualFold(res.Request.URL.Host, u.Host) ||
									res.Request.URL.EscapedPath() != u.EscapedPath() ||
									!inScope(res.Request.URL) ||
									stateChangingQuery(res.Request.URL.String()) {
									return workflow.Response{}, &contract.SQLControlFailure{Kind: "scope"}
								}
								data, readErr := io.ReadAll(io.LimitReader(res.Body, cfg.MaxBytes))
								if readErr != nil {
									return workflow.Response{}, &contract.SQLControlFailure{Kind: "response_read"}
								}
								if genericSQL && hasBoundForm && calls == 1 {
									if !strings.Contains(string(data), boundForm.marker) {
										return workflow.Response{}, errors.New("configured SQL form baseline marker not observed")
									}
									item.BaselineMarkerMatched = true
								}
								r = Response{URL: u.String(), StatusCode: res.StatusCode, Header: res.Header.Clone(), Body: string(data)}
								ok = true
							} else {
								r, ok = fetch(u.String())
							}
							report.Stats.WorkflowRequests += report.Stats.RequestsTotal - before
							report.Stats.WorkflowHTTPGets += report.Stats.RequestsTotal - before
							if !ok {
								return workflow.Response{}, errors.New("GET parameter request failed")
							}
							if def.ID == "mapped-approved-sql-boolean" && r.StatusCode == http.StatusServiceUnavailable && strings.Contains(r.Body, "LAB_REQUIREMENT_MISSING: pdo_sqlite") {
								return workflow.Response{}, errors.New("PHP PDO SQLite extension is unavailable; SQL assessment inconclusive")
							}
							if !contains(report.RuleChecked, u.String()) {
								report.RuleChecked = append(report.RuleChecked, u.String())
							}
							return workflow.Response{URL: r.URL, Method: "GET", Status: r.StatusCode, Headers: r.Header, Body: r.Body}, nil
						}
						executionContext := ctx
						if genericSQL {
							executionContext = contract.WithSQLGETSink(ctx, func(d contract.SQLGETDiagnostics) {
								item.Evidence = &d
								item.Reason = d.Reason
							})
						}
						f, e := workflow.ExecuteBound(executionContext, def, reg, scoped, workflow.Bindings{Candidate: candidateURL, Parameter: name, Probe: marker})
						attempted++
						if e != nil {
							item.Outcome = "inconclusive"
							if item.Reason == "" {
								item.Reason = "workflow execution failed"
							}
							report.Errors = append(report.Errors, fmt.Sprintf("workflow %s: %v", def.ID, e))
						} else if f != nil {
							item.Outcome = f.Status
							// Same parameter on a form action and URL is one observation,
							// but each candidate retains an independent assessment record.
							key := def.ID + "|" + u.Scheme + "://" + u.Host + u.Path + "|" + name
							if !observedTargets[key] {
								observedTargets[key] = true
								recordWorkflowFinding(f, address)
							}
						} else {
							item.Outcome = "not_observed"
							if genericSQL && item.Evidence != nil && item.Evidence.Outcome == "inconclusive" {
								item.Outcome = "inconclusive"
							}
							if genericSQL && len(item.FormContextLimitations) != 0 {
								item.Outcome = "inconclusive"
								item.Reason += "; form input context not fully verified"
							}
							if genericSQL && item.Reason == "" {
								item.Reason = "no repeatable boolean differential observed"
							}
						}
					}
					report.ParameterAssessments = append(report.ParameterAssessments, item)
				}
			}
			if attempted > 0 {
				report.Stats.WorkflowsExecuted++
			} else if cfg.Active {
				report.Stats.WorkflowsSkipped++
				reason := "no eligible in-scope GET parameters after workflow candidate selection and safety filtering"
				if len(addresses) > 0 {
					reason = "no GET probes executed: candidates excluded or request budget exhausted"
				}
				if missingFormContext > 0 {
					reason = "required GET form context unavailable for eligible candidates"
				}
				report.SkippedWorkflows = append(report.SkippedWorkflows, WorkflowSkip{ID: def.ID, Reason: reason})
			}
			continue
		}
		if def.ForEach == "file_parameter" {
			if !cfg.Active || cfg.FICanary == "" {
				report.Stats.WorkflowsSkipped++
				report.SkippedWorkflows = append(report.SkippedWorkflows, WorkflowSkip{ID: def.ID, Reason: "requires -active and an explicitly configured FI canary"})
				continue
			}
			// Assemble candidate parameter locations from discovered GET URLs and safe GET forms.
			candidates := map[string]map[string]bool{}
			for raw, names := range endpoints {
				if !candidatePathAllowed(def, raw) {
					continue
				}
				for name := range names {
					if (fileParameter(name) || (cfg.DiscoveryFilters[def.ID].Parameter == name && cfg.DiscoveryFilters[def.ID].Category == "file_path_input")) && !riskyParameter(name) {
						addProbeInput(candidates, raw, name)
					}
				}
			}
			for _, form := range report.Forms {
				if form.Method != "GET" || riskyAction(form.Action) || !candidatePathAllowed(def, form.Action) {
					continue
				}
				for _, name := range form.Fields {
					if (fileParameter(name) || (cfg.DiscoveryFilters[def.ID].Parameter == name && cfg.DiscoveryFilters[def.ID].Category == "file_path_input")) && !riskyParameter(name) {
						addProbeInput(candidates, form.Action, name)
					}
				}
			}
			// If the operator supplied an assessable file parameter, test that
			// exact URL and no discovered alternatives. This avoids changing
			// unrelated GET controls and preserves intentional query values.
			explicitNames := map[string]bool{}
			for name := range target.Query() {
				if (fileParameter(name) || (cfg.DiscoveryFilters[def.ID].Parameter == name && cfg.DiscoveryFilters[def.ID].Category == "file_path_input")) && !riskyParameter(name) {
					explicitNames[name] = true
				}
			}
			if len(explicitNames) > 0 {
				if candidatePathAllowed(def, target.String()) {
					candidates = map[string]map[string]bool{target.String(): explicitNames}
				} else {
					candidates = map[string]map[string]bool{}
				}
			}
			addresses := make([]string, 0, len(candidates))
			for raw := range candidates {
				if !riskyAction(raw) {
					addresses = append(addresses, raw)
				}
			}
			sort.Strings(addresses)
			fileAssessmentsBefore := len(report.ParameterAssessments)
			for _, address := range addresses {
				if report.Stats.ActiveRequests >= workflowActiveLimit {
					break
				}
				u, err := url.Parse(address)
				if err != nil || !inScope(u) || riskyAction(address) {
					continue
				}
				names := make([]string, 0, len(candidates[address]))
				for name := range candidates[address] {
					names = append(names, name)
				}
				sort.Strings(names)
				for _, name := range names {
					if filter, enabled := cfg.DiscoveryFilters[def.ID]; enabled && !discoveryCandidateMatches(filter, address, name) {
						continue
					}
					if report.Stats.ActiveRequests >= workflowActiveLimit {
						break
					}
					// Construct a separate scoped client function for the workflow.
					// Every test request passes through the same fetch and request budget.
					calls := 0
					scoped := func(c context.Context, path string) (workflow.Response, error) {
						var requestURL *url.URL
						if strings.HasPrefix(path, "http://") || strings.HasPrefix(path, "https://") {
							requestURL, err = url.Parse(path)
						} else {
							requestURL = resolveWorkflowPath(path)
						}
						if err != nil || requestURL == nil || !inScope(requestURL) || riskyAction(requestURL.String()) {
							return workflow.Response{}, errors.New("workflow request outside target scope")
						}
						// Baseline and mutated probe: only the latter is an active attempt.
						if calls > 0 {
							if report.Stats.ActiveRequests >= workflowActiveLimit {
								return workflow.Response{}, errors.New("shared active request budget exhausted")
							}
							report.Stats.ActiveRequests++
							report.Stats.FIRequests++
						}
						calls++
						before := report.Stats.RequestsTotal
						r, ok := fetch(requestURL.String())
						report.Stats.WorkflowRequests += report.Stats.RequestsTotal - before
						if !ok {
							return workflow.Response{}, fmt.Errorf("request failed for workflow candidate")
						}
						return workflow.Response{URL: r.URL, Method: "GET", Status: r.StatusCode, Headers: r.Header, Body: r.Body}, nil
					}
					item := ParameterAssessment{Workflow: def.ID, Method: "GET", URL: address, Parameter: name}
					var diagnostic contract.ValidationDiagnostic
					runCtx := contract.WithValidationSink(ctx, func(d contract.ValidationDiagnostic) { diagnostic = d })
					f, e := workflow.ExecuteBound(runCtx, def, reg, scoped, workflow.Bindings{Candidate: address, Parameter: name, Canary: cfg.FICanary, Marker: cfg.FIMarker})
					if e != nil {
						item.Outcome = "inconclusive"
						item.Reason = "workflow execution failed"
						report.Errors = append(report.Errors, fmt.Sprintf("workflow %s: %s", def.ID, e))
					} else if f != nil {
						item.Outcome = f.Status
						recordWorkflowFinding(f, address)
					} else {
						item.Outcome = "not_observed"
						if diagnostic.Outcome == "inconclusive" {
							item.Outcome = diagnostic.Outcome
						}
					}
					if diagnostic.Reason != "" && e == nil {
						item.Reason = diagnostic.Reason
					}
					report.ParameterAssessments = append(report.ParameterAssessments, item)
				}
			}
			if len(report.ParameterAssessments) > fileAssessmentsBefore {
				report.Stats.WorkflowsExecuted++
			} else {
				report.Stats.WorkflowsSkipped++
				report.SkippedWorkflows = append(report.SkippedWorkflows, WorkflowSkip{ID: def.ID, Reason: "no eligible in-scope file parameter or request budget exhausted"})
			}
			continue
		}
		// Numeric-string equivalence checks actively vary a security-sensitive input.
		// Unlike ordinary read-only GET workflows, they require explicit active consent.
		phpComparisonProof := false
		for _, step := range def.Steps {
			if step.Use == "verify.php_loose_comparison" || step.Use == "verify.php_deserialization_canary" || step.Use == "verify.php_sql_boolean" || step.Use == "verify.browser_xss_execution" || step.Use == "verify.command_injection_lab" || step.Use == "verify.chain_dependency" {
				phpComparisonProof = true
			}
		}
		if phpComparisonProof && !cfg.Active {
			report.Stats.WorkflowsSkipped++
			report.SkippedWorkflows = append(report.SkippedWorkflows, WorkflowSkip{ID: def.ID, Reason: "controlled PHP comparison/deserialization/SQL probes require -active"})
			continue
		}
		// Scope is a policy decision, not a network or workflow execution failure.
		// Check all URL steps first to avoid half-executed multi-step workflows.
		skipped := false
		for _, step := range def.Steps {
			if (step.Use == "http.get" || step.Use == "http.request") && step.Path != "" && !inScope(resolveWorkflowPath(step.Path)) {
				skipped = true
				break
			}
		}
		if skipped {
			report.Stats.WorkflowsSkipped++
			report.SkippedWorkflows = append(report.SkippedWorkflows, WorkflowSkip{ID: def.ID, Reason: "outside selected scope"})
			continue
		}
		// Preflight a complete ordinary HTTP workflow before sending its first
		// network request. Previously a later http.request could exhaust the
		// remaining active slots, mark the scan partial, and suppress already
		// reserved DVWA SQL and HTML checks in the outer scan command.
		requiredActive, requiredTotal := workflowMinimumRequestBudget(def)
		if !workflowHasEnoughBudget(report.Stats.ActiveRequests, report.Stats.RequestsTotal,
			workflowActiveLimit, cfg.MaxRequests, requiredActive, requiredTotal) {
			report.Stats.WorkflowsSkipped++
			report.SkippedWorkflows = append(report.SkippedWorkflows, WorkflowSkip{
				ID: def.ID, Reason: "not_assessed: insufficient remaining request budget for complete ordinary HTTP workflow",
			})
			continue
		}
		report.Stats.WorkflowsExecuted++
		workflowFetch := func(c context.Context, path string) (workflow.Response, error) {
			u := resolveWorkflowPath(path)
			if !inScope(u) {
				return workflow.Response{}, fmt.Errorf("workflow path outside target scope")
			}
			urlToCheck := u.String()
			before := report.Stats.RequestsTotal
			r, ok := fetch(urlToCheck)
			report.Stats.WorkflowRequests += report.Stats.RequestsTotal - before
			report.Stats.WorkflowHTTPGets += report.Stats.RequestsTotal - before
			if !ok {
				return workflow.Response{}, fmt.Errorf("request failed for workflow path %s", path)
			}
			if !contains(report.RuleChecked, urlToCheck) {
				report.RuleChecked = append(report.RuleChecked, urlToCheck)
			}
			return workflow.Response{URL: r.URL, Method: "GET", Status: r.StatusCode, Headers: r.Header, Body: r.Body}, nil
		}
		// Each workflow receives a fresh, isolated, server-issued cookie jar.
		// Never share its cookies with crawling, other workflows or named contexts.
		workflowJar, jarErr := cookiejar.New(nil)
		if jarErr != nil {
			return Report{}, jarErr
		}
		workflowClient := *client
		workflowClient.Jar = workflowJar
		requestFetch := func(c context.Context, spec contract.Request) (workflow.Response, error) {
			u := resolveWorkflowPath(spec.URL)
			if strings.HasPrefix(spec.URL, "http://") || strings.HasPrefix(spec.URL, "https://") {
				parsed, parseErr := url.Parse(spec.URL)
				if parseErr != nil {
					return workflow.Response{}, parseErr
				}
				u = parsed
			}
			if u == nil || !inScope(u) || u.User != nil {
				return workflow.Response{}, errors.New("HTTP request outside target scope")
			}
			if spec.Method == http.MethodPost && !cfg.Active {
				return workflow.Response{}, errors.New("POST workflow requires -active")
			}
			approvedLogin := spec.Purpose == "approved_form_login" && spec.Method == http.MethodPost && spec.AuthContext == "workflow_session" && strings.HasSuffix(strings.ToLower(u.Path), "/login.php") && (u.Hostname() == "127.0.0.1" || (privateDVWA && u.Path == "/dvwa/login.php"))
			approvedSetting := spec.Purpose == "approved_dvwa_security_low" && privateDVWA && spec.Method == http.MethodPost && spec.AuthContext == "workflow_session" && u.Path == "/dvwa/security.php"
			if spec.Purpose != "" && !approvedLogin && !approvedSetting {
				return workflow.Response{}, errors.New("unsupported authentication request purpose or non-loopback login")
			}
			if spec.Method != http.MethodGet && spec.Method != http.MethodPost {
				return workflow.Response{}, errors.New("unsupported HTTP method")
			}
			if spec.Method == http.MethodPost && riskyAction(u.String()) && !approvedLocalUploadFixture(def, u, spec) && !approvedLogin && !approvedSetting {
				return workflow.Response{}, errors.New("POST target disallowed by safety checks")
			}
			if report.Stats.ActiveRequests >= workflowActiveLimit {
				return workflow.Response{}, errors.New("active request budget exhausted")
			}
			var body io.Reader
			if spec.Method == http.MethodPost {
				body = strings.NewReader(spec.Body)
				report.Stats.ActiveRequests++
				if approvedLogin {
					report.Stats.AuthenticationPosts++
				}
				if approvedSetting {
					report.Stats.PrerequisitePosts++
				}
			} else if phpComparisonProof || (privateDVWA && spec.AuthContext == "workflow_session" && spec.Method == http.MethodGet && u.Path == "/dvwa/vulnerabilities/sqli/" && u.RawQuery != "") {
				// Approved SQL control GET requests count against the active budget.
				report.Stats.ActiveRequests++
				if privateDVWA && u.Path == "/dvwa/vulnerabilities/sqli/" && u.RawQuery != "" {
					report.Stats.SQLControlGets++
				}
			}
			req, err := http.NewRequestWithContext(c, spec.Method, u.String(), body)
			if err != nil {
				return workflow.Response{}, err
			}
			req.Header.Set("User-Agent", "vulnora/0.13 (authorized security assessment)")
			switch spec.AuthContext {
			case "anonymous":
				// Never attach user-provided credentials to an anonymous request.
			case "workflow_session":
				// Let the isolated jar send only cookies issued by this workflow's server.
			case "", "configured":
				if cfg.Cookie != "" {
					req.Header.Set("Cookie", cfg.Cookie)
				}
			default:
				cookie, found := namedContexts[spec.AuthContext]
				if !found {
					return workflow.Response{}, errors.New("unknown named auth context")
				}
				req.Header.Set("Cookie", cookie)
			}
			// Prevent workflow-defined headers from replacing credentials.
			if strings.EqualFold(spec.Header, "Cookie") || strings.EqualFold(spec.Header, "Authorization") {
				return workflow.Response{}, errors.New("credential headers must use configured authentication contexts")
			}
			if spec.Header != "" {
				req.Header.Set(spec.Header, spec.HeaderValue)
			}
			before := report.Stats.RequestsTotal
			requestClient := client
			if spec.AuthContext == "anonymous" {
				// Do not follow auth redirects or inherit any session cookie jar.
				isolated := *client
				isolated.Jar = nil
				isolated.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
				requestClient = &isolated
			}
			if spec.AuthContext == "workflow_session" {
				requestClient = &workflowClient
			}
			if spec.AuthContext == "workflow_session" && spec.Method == http.MethodGet && privateDVWA {
				isolated := *requestClient
				isolated.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
				requestClient = &isolated
			}
			res, err := requestClient.Do(req)
			report.Stats.WorkflowRequests += report.Stats.RequestsTotal - before
			if spec.Method == http.MethodGet {
				report.Stats.WorkflowHTTPGets += report.Stats.RequestsTotal - before
			}
			if err != nil {
				return workflow.Response{}, err
			}
			defer res.Body.Close()
			if !inScope(res.Request.URL) {
				return workflow.Response{}, errors.New("request redirected outside target scope")
			}
			data, err := io.ReadAll(io.LimitReader(res.Body, cfg.MaxBytes))
			if err != nil {
				return workflow.Response{}, err
			}
			if !contains(report.RuleChecked, u.String()) {
				report.RuleChecked = append(report.RuleChecked, u.String())
			}
			return workflow.Response{URL: res.Request.URL.String(), Method: spec.Method, Status: res.StatusCode, Headers: res.Header.Clone(), Body: string(data), AuthContext: effectiveAuthContext(spec.AuthContext), ObservedAt: time.Now()}, nil
		}
		workflowCtx := contract.WithRequestFetch(ctx, requestFetch)
		commandFixture := false
		deserializationFixture := false
		for _, step := range def.Steps {
			if step.Use == "verify.command_injection_lab" {
				commandFixture = true
			}
			if step.Use == "verify.php_deserialization_canary" {
				deserializationFixture = true
			}
		}
		var validationDiagnostic contract.ValidationDiagnostic
		if cveMarkerProof {
			workflowCtx = contract.WithCVEMarkerSettings(workflowCtx, contract.CVEMarkerSettings{
				URL: cveProofTarget, Approved: true,
			})
			workflowCtx = contract.WithValidationSink(workflowCtx, func(d contract.ValidationDiagnostic) {
				validationDiagnostic = d
			})
		}
		phpinfoPublicCheck := def.ID == "phpinfo-workflow" && len(def.Steps) == 2 && def.Steps[1].Use == "response.phpinfo_public"
		if phpinfoPublicCheck {
			workflowCtx = contract.WithValidationSink(workflowCtx, func(d contract.ValidationDiagnostic) { validationDiagnostic = d })
		}
		if commandFixture || deserializationFixture {
			workflowCtx = contract.WithValidationSink(workflowCtx, func(d contract.ValidationDiagnostic) { validationDiagnostic = d })
		}
		f, e := workflow.Execute(workflowCtx, def, reg, workflowFetch)
		if phpinfoPublicCheck {
			outcome, reason := validationDiagnostic.Outcome, validationDiagnostic.Reason
			if e != nil || outcome == "" {
				outcome, reason = "inconclusive", "anonymous PHPinfo workflow could not complete verification"
			}
			report.ParameterAssessments = append(report.ParameterAssessments, ParameterAssessment{
				Workflow: def.ID, Method: "GET", URL: resolveWorkflowPath("./phpinfo.php").String(),
				Outcome: outcome, Reason: reason,
			})
			if f != nil && outcome == "public_exposure_confirmed" {
				f.Status = "confirmed"
				f.Evidence = "Anonymous GET returned HTTP 200 HTML with PHPinfo-specific structural markers; public information disclosure verified, not code execution"
			}
		}
		if commandFixture {
			outcome, reason := validationDiagnostic.Outcome, validationDiagnostic.Reason
			if e != nil || outcome == "" || (outcome == "confirmed" && f == nil) {
				outcome, reason = "inconclusive", "controlled fixture workflow did not complete verification"
			}
			address := ""
			if len(def.Steps) > 0 {
				if u := resolveWorkflowPath(def.Steps[0].Path); u != nil {
					u.RawQuery = ""
					address = u.String()
				}
			}
			report.ParameterAssessments = append(report.ParameterAssessments, ParameterAssessment{Workflow: def.ID, Method: "GET", URL: address, Parameter: "input", Outcome: outcome, Reason: reason})
		}
		if deserializationFixture {
			outcome, reason := validationDiagnostic.Outcome, validationDiagnostic.Reason
			if e != nil || outcome == "" || (outcome == "confirmed" && f == nil) || (outcome == "assessed_no_finding" && f != nil) {
				outcome, reason = "inconclusive", "controlled deserialization fixture did not complete an independently verified outcome"
			}
			address := ""
			for _, step := range def.Steps {
				if step.Use != "http.get" || step.Path == "" {
					continue
				}
				if u := resolveWorkflowPath(step.Path); u != nil {
					u.RawQuery = ""
					u.Fragment = ""
					address = u.String()
				}
				break
			}
			report.ParameterAssessments = append(report.ParameterAssessments, ParameterAssessment{
				Workflow: def.ID, Method: "GET", URL: address, Parameter: "data", Outcome: outcome, Reason: reason,
			})
		}
		if cveMarkerProof {
			outcome, reason := validationDiagnostic.Outcome, validationDiagnostic.Reason
			if e != nil || outcome == "" || (outcome == "confirmed" && f == nil) {
				outcome = "inconclusive"
				reason = "bounded CVE marker proof did not complete"
			}
			report.ParameterAssessments = append(report.ParameterAssessments, ParameterAssessment{
				Workflow: def.ID, Method: "POST", URL: cveProofTarget,
				Outcome: outcome, Reason: reason,
			})
			if f != nil && outcome == "confirmed" {
				report.Findings = append(report.Findings, Finding{
					Kind: "vulnerability", RuleID: def.ID, VulnerabilityID: def.VulnerabilityID,
					Name: def.Name, Severity: def.Severity, Status: "confirmed", URL: cveProofTarget,
					Evidence: "Two independent unpredictable PHP echo markers returned after negative controls; neither request body nor markers retained",
					VerifiedEffect: "Bounded remote PHP code interpretation verified; operating-system command execution and shell access not tested",
					ExploitabilityStatus: "bounded_code_execution_verified",
					CVSSNotScoredReason: "Only a harmless echo primitive was exercised; broader code-execution impact not directly tested",
					Description: def.Description, Remediation: def.Remediation, CWE: def.CWE,
					OWASP: def.OWASP, Area: def.Area, References: strings.Split(def.References, ","),
					MappingBasis: declaredBasis(f),
				})
			}
			continue
		}
		if e != nil {
			report.Errors = append(report.Errors, fmt.Sprintf("workflow %s: %s", def.ID, e))
			continue
		}
		if f != nil {
			for _, step := range def.Steps {
				if step.Use == "auth.verify_session" && f.Kind == "observation" {
					report.AuthStatus = "isolated_workflow_session_verified"
				}
			}
			if f.Kind == "chain" {
				report.ChainAssessments = append(report.ChainAssessments, Finding{Kind: f.Kind, RuleID: f.ID, Name: f.Name, Severity: f.Severity, Status: f.Status, URL: f.URL, Evidence: f.Evidence, StageOne: f.StageOne, StageTwo: f.StageTwo, Description: f.Description, EvidenceRecords: f.EvidenceRecords})
			} else if f.Kind == "observation" {
				report.Observations = append(report.Observations, Finding{Kind: f.Kind, VulnerabilityID: f.VulnerabilityID, RuleID: f.ID, Name: f.Name, Severity: f.Severity, Status: f.Status, URL: f.URL, Evidence: f.Evidence, Description: f.Description, Remediation: f.Remediation, Requires: f.Requires, Provides: f.Provides, EvidenceRecords: f.EvidenceRecords, Verification: f.Verification, CWE: f.CWE, OWASP: f.OWASP, Area: f.Area, References: f.References, MappingBasis: declaredBasis(f)})
			} else {
				report.Findings = append(report.Findings, Finding{Kind: f.Kind, VulnerabilityID: f.VulnerabilityID, RuleID: f.ID, Name: f.Name, Severity: f.Severity, Status: f.Status, URL: f.URL, Evidence: f.Evidence, Description: f.Description, Remediation: f.Remediation, Requires: f.Requires, Provides: f.Provides, EvidenceRecords: f.EvidenceRecords, Verification: f.Verification, CWE: f.CWE, OWASP: f.OWASP, Area: f.Area, References: f.References, MappingBasis: declaredBasis(f)})
			}
		}
	}
	report.VerifiedCapabilities = state.Capabilities()
	// Benign reflection probes share the hard 20-active-request ceiling with
	// dynamic workflows. A generic GET workflow must not disable reflection
	// discovery entirely; only remaining budget can be used.
	// Only URL parameters and safe GET forms are considered; no POST forms are submitted.
	if cfg.Active && !cfg.DisableAutoProbes {
		nonce := make([]byte, 8)
		if _, err := rand.Read(nonce); err != nil {
			return Report{}, err
		}
		token := "vulnora" + hex.EncodeToString(nonce)
		// Harmless HTML metacharacters distinguish literal text reflection from
		// escaped markup. This is not an executable XSS payload.
		reflectionValue := token + "<vulnora-check>"
		probeBudget := cfg.MaxActiveRequests
		// Do not duplicate a GET parameter already probed by a dynamic
		// workflow. Inconclusive/skipped inputs remain eligible for benign
		// reflection triage; executed inputs are not replayed.
		probedGET := map[string]bool{}
		reflectionWorkflows := map[string]bool{}
		for _, def := range defs {
			for _, step := range def.Steps {
				if step.Use == "response.reflection_new" || step.Use == "response.reflection_context_observed" || step.Use == "response.post_reflection_new" {
					reflectionWorkflows[def.ID] = true
				}
			}
		}
		for _, assessment := range report.ParameterAssessments {
			// SQL controls and reflection use distinct, non-interchangeable
			// probes. SQL assessment must not suppress XSS reflection triage.
			if !reflectionWorkflows[assessment.Workflow] || assessment.Method != http.MethodGet || assessment.Parameter == "" || assessment.Outcome == "skipped" || assessment.Outcome == "not_assessed" {
				continue
			}
			u, err := url.Parse(assessment.URL)
			if err == nil && u != nil {
				probedGET[u.Scheme+"://"+u.Host+u.Path+"|"+assessment.Parameter] = true
			}
		}
		// Param sets are keyed by action URL, so we can also test GET form fields
		// absent from the original URL query string.
		probeInputs := map[string]map[string]bool{}
		for raw, names := range endpoints {
			for name := range names {
				addProbeInput(probeInputs, raw, name)
			}
		}
		for _, form := range report.Forms {
			if form.Method != "GET" || riskyAction(form.Action) {
				continue
			}
			// Only identified, enabled text-like GET controls may be probed.
			// Hidden, submit, choice and sensitive controls are not test inputs.
			for _, control := range form.Controls {
				if control.Role == "testable_input" && !control.Disabled {
					addProbeInput(probeInputs, form.Action, control.Name)
				}
			}
		}
		// A path+parameter represents one reflection triage target. Query
		// variations should not consume the finite active budget repeatedly.
		triagedGET := map[string]bool{}
		// Prefer explicitly discovered, text-like GET form controls when the
		// bounded request budget is tight. Router/file selectors are not
		// omitted; they are attempted after text inputs if budget remains.
		preferred := map[string]bool{}
		for _, form := range report.Forms {
			if form.Method != http.MethodGet || riskyAction(form.Action) {
				continue
			}
			u, err := url.Parse(form.Action)
			if err != nil || u == nil || !inScope(u) {
				continue
			}
			for _, control := range form.Controls {
				if control.Role == "testable_input" && !control.Disabled && !riskyParameter(control.Name) {
					preferred[u.Scheme+"://"+u.Host+u.Path+"|"+control.Name] = true
				}
			}
		}
		candidates := orderedReflectionCandidates(probeInputs, preferred)
		// Prefer an independent reflection check on inputs where another
		// vulnerability family did not already produce positive evidence.
		// This is based on assessment outcomes, never URL names or DVWA paths.
		// A SQL control result is not evidence of HTML reflection either way.
		candidates = prioritizeIndependentReflection(candidates, report.ParameterAssessments, preferred)
		for _, candidate := range candidates {
			raw, name := candidate.raw, candidate.name
			u, err := url.Parse(raw)
			if err != nil || !inScope(u) || stateChangingQuery(raw) {
				continue
			}
			identity := u.Scheme + "://" + u.Host + u.Path + "|" + name
			if riskyParameter(name) || probedGET[identity] || triagedGET[identity] {
				continue
			}
			if report.Stats.ActiveRequests >= probeBudget {
				report.ParameterAssessments = append(report.ParameterAssessments, ParameterAssessment{
					Workflow: "automatic-reflection-triage", Method: http.MethodGet, URL: raw,
					Parameter: name, Outcome: "skipped", Reason: "active probe budget exhausted",
				})
				break
			}

			if cfg.FICanary != "" && fileParameter(name) {
				if fiWorkflowPresent {
					continue
				}
				// The baseline must not already contain the canary marker.
				base, baseOK := fetch(raw)
				if !baseOK || strings.Contains(base.Body, cfg.FIMarker) {
					continue
				}
				probe := *u
				q := probe.Query()
				q.Set(name, cfg.FICanary)
				probe.RawQuery = q.Encode()
				if !inScope(&probe) {
					continue
				}
				triagedGET[identity] = true
				report.Stats.ActiveRequests++
				report.Stats.FIRequests++
				resp, ok := fetch(probe.String())
				if ok && resp.StatusCode >= 200 && resp.StatusCode < 300 && strings.Contains(resp.Body, cfg.FIMarker) {
					report.Findings = append(report.Findings, Finding{
						RuleID: "fi-canary", Name: "Controlled local file inclusion canary observed",
						Severity: "medium", Status: "confirmed", URL: raw, Parameter: name,
						Evidence:    fmt.Sprintf("Canary marker appeared only after supplying controlled relative file path to GET parameter %q; no system files were requested", name),
						Description: "A controlled test file was returned via a user-controlled file parameter. This confirms the canary was retrievable, not arbitrary file access or code execution.",
						Remediation: "Use a fixed allowlist of page identifiers and resolve files only from an approved directory.",
					})
				}
				continue
			}
			probe := *u
			q := probe.Query()
			q.Set(name, reflectionValue)
			probe.RawQuery = q.Encode()
			if !inScope(&probe) {
				continue
			}
			triagedGET[identity] = true
			report.Stats.ActiveRequests++
			resp, ok := fetch(probe.String())
			reflectionAssessment := ParameterAssessment{Workflow: "automatic-reflection-triage", Method: http.MethodGet, URL: raw, Parameter: name, Outcome: "not_observed", Reason: "benign marker not reflected in an eligible HTML response"}
			if !ok || resp.StatusCode < 200 || resp.StatusCode >= 400 || !isHTML(resp.Header.Get("Content-Type"), resp.Body) {
				reflectionAssessment.Outcome = "inconclusive"
				reflectionAssessment.Reason = "request failed or response was not an eligible HTML response"
				report.ParameterAssessments = append(report.ParameterAssessments, reflectionAssessment)
				continue
			}
			if strings.Contains(resp.Body, token) {
				reflectionAssessment.Outcome = "observed"
				reflectionAssessment.Reason = reflectionContextResult(resp.Body, token)
				report.ParameterAssessments = append(report.ParameterAssessments, reflectionAssessment)
				report.Findings = append(report.Findings, Finding{
					RuleID: "input-reflection", Name: "Reflected input (XSS requires further verification)",
					Severity: "info", Status: "potential", URL: raw, Parameter: name,
					Evidence:    fmt.Sprintf("Benign marker reflected in HTML response for GET parameter %q; %s", name, reflectionAssessment.Reason),
					Description: "Untrusted input is returned in a response. Markup escaping observations alone do not establish executable XSS.",
					Remediation: "Apply context-appropriate output encoding and review the reflection context.",
				})
			} else {
				report.ParameterAssessments = append(report.ParameterAssessments, reflectionAssessment)
			}
		}
	}
	sort.Strings(report.Checked)
	sort.Strings(report.RuleChecked)
	for address, p := range endpoints {
		names := make([]string, 0, len(p))
		for name := range p {
			names = append(names, name)
		}
		sort.Strings(names)
		report.Endpoints = append(report.Endpoints, Endpoint{URL: address, Parameters: names})
	}
	sort.Slice(report.Endpoints, func(i, j int) bool { return report.Endpoints[i].URL < report.Endpoints[j].URL })
	sort.Slice(report.Forms, func(i, j int) bool {
		if report.Forms[i].Page == report.Forms[j].Page {
			return report.Forms[i].Action < report.Forms[j].Action
		}
		return report.Forms[i].Page < report.Forms[j].Page
	})
	// Consolidate equivalent observations by normalized vulnerability identity and endpoint.
	// Keep original detection sources, strongest defensible status, and distinct proof.
	// Passive: reads responses already received; sends no requests.
	report.Findings = append(report.Findings, sqlErrorSignals(responses)...)
	report.Findings = consolidateFindings(report.Findings)
	for _, v := range tech {
		report.Technologies = append(report.Technologies, v)
	}
	sort.Slice(report.Technologies, func(i, j int) bool { return report.Technologies[i].Name < report.Technologies[j].Name })
	report.RuntimeEvidence = runtimeEvidence(responses)
	report.PHPVersionEvidence = reconcilePHPVersion(responses)
	if cfg.AdvisoriesFile != "" {
		phpVersion, source := report.PHPVersionEvidence.Version, "reconciled PHP version disclosures"
		report.AdvisoryAssessments = advisory.Evaluate(advisoryDB, phpVersion, source)
		if cfg.DeploymentIdentity != nil {
			identity := *cfg.DeploymentIdentity

			if phpVersion != "" {
				observed, observedErr := advisory.ParseVersion(phpVersion)
				supplied, suppliedErr := advisory.ParseVersion(identity.PHPVersion)

				if observedErr != nil || suppliedErr != nil || observed != supplied {
					return Report{}, errors.New("deployment PHP version conflicts with observed target version")
				}
			}

			deploymentResults, deploymentErr := advisory.EvaluateDeployment(
				advisoryDB,
				identity,
			)
			if deploymentErr != nil {
				return Report{}, fmt.Errorf("deployment advisory assessment: %w", deploymentErr)
			}

			report.DeploymentAssessments = deploymentResults
		}
		snapshot := advisoryDB.Snapshot(time.Now())
		report.AdvisoryCatalog = &snapshot
	}
	// Execute only selected declarative advisory workflows, after reconnaissance.
	// These steps consume offline assessment evidence and cannot send HTTP requests.
	for _, def := range defs {
		if len(def.Steps) != 1 || def.Steps[0].Use != "advisory.upstream_affected" {
			continue
		}
		if cfg.AdvisoriesFile == "" {
			report.Stats.WorkflowsSkipped++
			report.SkippedWorkflows = append(report.SkippedWorkflows, WorkflowSkip{ID: def.ID, Reason: "advisory database not configured"})
			continue
		}
		exists := false
		for _, a := range report.AdvisoryAssessments {
			if a.ID == def.Steps[0].Value {
				exists = true
				break
			}
		}
		if !exists {
			report.Errors = append(report.Errors, fmt.Sprintf("workflow %s: advisory %s not in database", def.ID, def.Steps[0].Value))
			continue
		}
		workflowCtx := advisoryops.WithAssessments(ctx, report.AdvisoryAssessments)
		f, e := workflow.Execute(workflowCtx, def, reg, nil)
		if e != nil {
			report.Errors = append(report.Errors, fmt.Sprintf("workflow %s: %s", def.ID, e))
			continue
		}
		report.Stats.WorkflowsExecuted++
		if f != nil {
			// This is only an observed applicability indicator, not a confirmed vulnerability.
			report.Observations = append(report.Observations, Finding{
				Kind: "observation", RuleID: f.ID, Name: f.Name, Severity: f.Severity,
				Status: "observed", URL: cfg.Target, Evidence: f.Evidence,
				Description: f.Description, Remediation: f.Remediation, EvidenceRecords: f.EvidenceRecords,
			})
		}
	}
	report.Stats.PagesCrawled = len(report.Checked)
	if budgetExhausted {
		report.Status = "partial"
		report.Errors = append(report.Errors, "HTTP request ceiling reached; assessment coverage may be incomplete")
	}
	if cfg.Cookie != "" && report.AuthStatus == "not-configured" {
		report.AuthStatus = "cookie-supplied-unverified"
	} else if len(namedContexts) > 0 && report.AuthStatus == "not-configured" {
		report.AuthStatus = "named-contexts-supplied-unverified"
	}
	report.Stats.Errors = len(report.Errors)
	if report.Stats.PagesCrawled == 0 {
		report.Status = "failed"
		report.Errors = append(report.Errors, "no crawl pages could be processed; findings cannot be interpreted as a clean scan")
		report.Stats.Errors = len(report.Errors)
	} else if report.Stats.Errors > 0 {
		report.Status = "partial"
	}
	populateFindingAssessmentMetadata(&report)
	annotateScanFindingTaxonomy(&report)
	report.WorkflowOutcomes = reconcileWorkflowOutcomes(defs, report)
	report.AssessmentResults = normalizeAssessmentResults(report)
	report.CapabilityLinks = CorrelateCapabilities(defs, report.VerifiedCapabilities, report.Findings)
	redactReportURLs(&report)
	return report, nil
}

// populateFindingAssessmentMetadata records evidence-backed effects in the scan
// JSON so reports need not infer them from prose. The bounded proof is not a
// claim of arbitrary code execution or broader system compromise.
func populateFindingAssessmentMetadata(report *Report) {
	for i := range report.Findings {
		f := &report.Findings[i]
		if f.Status != "confirmed" {
			continue
		}
		if f.VerifiedEffect != "" {
			if f.ExploitabilityStatus == "" {
				f.ExploitabilityStatus = "bounded_effect_verified"
			}
			continue
		}
		if f.Name == "Exposed PHP configuration page" &&
			strings.Contains(strings.ToLower(f.Evidence), "http 200") &&
			strings.Contains(strings.ToLower(f.Evidence), "phpinfo") &&
			strings.Contains(strings.ToLower(f.Evidence), "php version") {
			f.VerifiedEffect = "PHP configuration information was retrieved from an HTTP 200 phpinfo page; no further exploitation demonstrated"
			f.ExploitabilityStatus = "bounded_effect_verified"
			continue
		}
		if f.RuleID == "php-controlled-deserialization-vulnerable" {
			for _, rec := range f.EvidenceRecords {
				if rec.Operation == "verify.php_deserialization_canary" && rec.Observation == "condition satisfied" {
					f.VerifiedEffect = "Owned localhost fixture demonstrated bounded PHP object __wakeup execution; gadget-chain execution and system compromise were not assessed"
					f.ExploitabilityStatus = "bounded_effect_verified"
					break
				}
			}
			continue
		}
		if f.RuleID == "php-controlled-command-vulnerable" {
			for _, rec := range f.EvidenceRecords {
				if rec.Operation == "verify.command_injection_lab" && rec.Observation == "condition satisfied" {
					f.VerifiedEffect = "Owned localhost fixture demonstrated bounded command separator interpretation; unrestricted command execution and host access were not assessed"
					f.ExploitabilityStatus = "bounded_effect_verified"
					break
				}
			}
			continue
		}
		if f.Name == "Bounded command interpretation in explicitly authorized DVWA Low lab" &&
			strings.Contains(strings.ToLower(f.Evidence), "workflow matched: verified") &&
			strings.HasSuffix(strings.TrimRight(f.URL, "/"), "/dvwa/vulnerabilities/exec") {
			f.VerifiedEffect = "Approved DVWA Low workflow verified bounded shell separator interpretation; broader command execution and system access remain unverified"
			f.ExploitabilityStatus = "bounded_effect_verified"
		}
	}
	// Score after controlled verification has populated VerifiedEffect.
	// Do not infer broader effects from a 'confirmed' label alone.
	for i := range report.Findings {
		f := &report.Findings[i]
		f.CVSS, f.CVSSNotScoredReason = assessment.FindingCVSSDecision(assessment.CVSSFindingContext{
			Name: f.Name, Status: f.Status, Evidence: f.Evidence, Endpoint: f.URL,
			RuleID: f.RuleID, VerifiedEffect: f.VerifiedEffect, AuthStatus: report.AuthStatus,
		}, f.CVSS)
	}
}

// annotateScanFindingTaxonomy places the same evidence-scoped CWE/OWASP
// classifications in raw scan JSON that offline reporting adds to summaries.
// It never changes finding severity, status, or verified effects.
func annotateScanFindingTaxonomy(report *Report) {
	for i := range report.Findings {
		f := &report.Findings[i]
		if f.MappingBasis == assessment.WorkflowDeclaredBasis {
			// Author-declared CWE/OWASP from the workflow file is kept as is.
			f.CWEName = assessment.CWEName(f.CWE)
			continue
		}
		mapping := assessment.AssessFindingTaxonomy(
			f.VulnerabilityID, f.Name, f.Status, f.URL, f.Parameter, f.Evidence,
		)
		f.CWE = mapping.CWE
		f.CWEName = mapping.CWEName
		f.OWASP = mapping.OWASP
		f.MappingBasis = mapping.MappingBasis
		f.TaxonomyNotAssignedReason = mapping.NotAssignedReason
	}
}

func contains(items []string, v string) bool {
	for _, x := range items {
		if x == v {
			return true
		}
	}
	return false
}
func mustURL(s string) *url.URL { u, _ := url.Parse(s); return u }
func normalizeURL(u *url.URL) *url.URL {
	v := *u
	v.Fragment = ""
	if v.Path == "" {
		v.Path = "/"
	}
	return &v
}
func sameOrigin(a, b *url.URL) bool {
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Host, b.Host)
}
func WriteJSON(path string, report Report) error {
	// The CLI can append validated Chromium DVWA findings after Scan returns.
	// Reapply the same evidence-scoped taxonomy at the final output boundary
	// so late verified findings receive CWE/OWASP in raw scan JSON too.
	annotateScanFindingTaxonomy(&report)
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0644)
}

// looksLikeLogin is a heuristic only, not evidence that authentication succeeded or failed.
func looksLikeLogin(address, body string) bool {
	u, err := url.Parse(address)
	if err != nil {
		return false
	}
	path := strings.ToLower(u.Path)
	if strings.Contains(path, "login") || strings.Contains(path, "signin") {
		return true
	}
	b := strings.ToLower(body)
	return strings.Contains(b, "type=\"password\"") || strings.Contains(b, "type='password'")
}

// verifyPHPInfo confirms distinctive phpinfo output on already-crawled pages.
// It never guesses endpoints or executes PHP code.
func verifyPHPInfo(r Response) []Finding {
	if r.StatusCode != http.StatusOK || !isHTML(r.Header.Get("Content-Type"), r.Body) {
		return nil
	}
	body := strings.ToLower(html.UnescapeString(r.Body))
	if !strings.Contains(body, "php version") ||
		!(strings.Contains(body, "phpinfo()") || strings.Contains(body, "php credits")) {
		return nil
	}
	return []Finding{{RuleID: "phpinfo-verified", Name: "Exposed PHP configuration page", Severity: "medium", Status: "confirmed",
		URL: r.URL, Evidence: "HTTP 200 HTML response includes PHP Version and phpinfo-specific markers",
		Description: "A phpinfo-style page is accessible within the authorized crawl scope; this verifies exposure, not code execution.",
		Remediation: "Remove or restrict access to phpinfo pages in deployed environments."}}
}

// Do not send even benign probes into endpoints likely to change server state.
func riskyParameter(name string) bool {
	switch strings.ToLower(name) {
	case "password", "password_new", "password_conf", "pass", "token", "csrf", "user_token", "logout", "delete", "remove", "action", "submit", "upload", "create_db", "security", "phpids":
		return true
	}
	return false
}

// Canary paths are intentionally relative and cannot reference schemes, traversal,
// backslashes or query strings. Users must place a harmless file in their own lab.
func validCanary(path string) bool {
	if path == "" || strings.HasPrefix(path, "/") || strings.ContainsAny(path, "\\?#:%") {
		return false
	}
	for _, part := range strings.Split(path, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

type reflectionCandidate struct{ raw, name string }

// orderedReflectionCandidates schedules safe discovered text fields ahead of
// generic query parameters, and file-router selectors last. This only changes
// candidate order; scope, authorization and all budgets are unchanged.
func orderedReflectionCandidates(inputs map[string]map[string]bool, preferred map[string]bool) []reflectionCandidate {
	var candidates []reflectionCandidate
	for raw, names := range inputs {
		for name := range names {
			candidates = append(candidates, reflectionCandidate{raw: raw, name: name})
		}
	}
	priority := func(candidate reflectionCandidate) int {
		u, err := url.Parse(candidate.raw)
		if err == nil && u != nil && preferred[u.Scheme+"://"+u.Host+u.Path+"|"+candidate.name] {
			return 0
		}
		if fileParameter(candidate.name) {
			return 2
		}
		return 1
	}
	sort.Slice(candidates, func(i, j int) bool {
		pi, pj := priority(candidates[i]), priority(candidates[j])
		if pi != pj {
			return pi < pj
		}
		if candidates[i].raw != candidates[j].raw {
			return candidates[i].raw < candidates[j].raw
		}
		return candidates[i].name < candidates[j].name
	})
	return candidates
}

// prioritizeIndependentReflection preserves the ordinary input/control ordering,
// except that text fields with a negative result from a distinct vulnerability
// workflow take precedence over text fields already showing positive evidence.
// Nothing about the target hostname, URL path, or parameter spelling determines
// whether SQL or reflection testing is applicable.
func prioritizeIndependentReflection(candidates []reflectionCandidate, assessments []ParameterAssessment, preferred map[string]bool) []reflectionCandidate {
	signals := make(map[string]int)
	for _, a := range assessments {
		if !strings.EqualFold(a.Method, http.MethodGet) || a.Parameter == "" || a.Workflow == "automatic-reflection-triage" {
			continue
		}
		u, err := url.Parse(a.URL)
		if err != nil || u == nil {
			continue
		}
		id := u.Scheme + "://" + u.Host + u.Path + "|" + a.Parameter
		switch a.Outcome {
		case "not_observed":
			signals[id] = -1
		case "observed", "confirmed", "potential":
			if signals[id] >= 0 {
				signals[id] = 1
			}
		}
	}
	result := append([]reflectionCandidate(nil), candidates...)
	priority := func(c reflectionCandidate) int {
		u, err := url.Parse(c.raw)
		if err != nil || u == nil {
			return 100
		}
		id := u.Scheme + "://" + u.Host + u.Path + "|" + c.name
		if preferred[id] {
			// Among discovered free-text controls, assess independent
			// negative-control inputs first, not already-positive SQL inputs.
			return 10 + signals[id]
		}
		if fileParameter(c.name) {
			return 30
		}
		return 20 + signals[id]
	}
	sort.SliceStable(result, func(i, j int) bool { return priority(result[i]) < priority(result[j]) })
	return result
}

func addProbeInput(inputs map[string]map[string]bool, raw, name string) {
	if name == "" || riskyParameter(name) {
		return
	}
	if inputs[raw] == nil {
		inputs[raw] = map[string]bool{}
	}
	inputs[raw][name] = true
}
func riskyAction(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return true
	}
	p := strings.ToLower(u.Path)
	for _, part := range []string{"logout", "setup", "delete", "reset", "csrf", "brute", "upload", "security.php", "login"} {
		if strings.Contains(p, part) {
			return true
		}
	}
	return stateChangingQuery(raw)
}

// Detect URL query controls that mutate application state. A GET may still be unsafe.
func stateChangingQuery(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return true
	}
	for name, values := range u.Query() {
		switch strings.ToLower(name) {
		case "do", "action", "operation", "cmd":
			for _, value := range values {
				v := strings.ToLower(strings.TrimSpace(value))
				for _, prefix := range []string{"toggle", "reset", "delete", "remove", "logout", "disable", "enable", "setup", "drop", "truncate"} {
					if strings.HasPrefix(v, prefix) {
						return true
					}
				}
			}
		}
	}
	return false
}
func fileParameter(name string) bool {
	switch strings.ToLower(name) {
	case "page", "file", "template", "include", "view":
		return true
	}
	return false
}

// countingTransport measures actual HTTP dispatches, including redirected requests.
// Cache hits are not counted. Each Run uses its own transport wrapper and counter.
type countingTransport struct {
	base      http.RoundTripper
	count     *int
	max       int
	exhausted *bool
}

func (t countingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if stateChangingQuery(req.URL.String()) && !(req.Context().Value(mutSecurityTogglePermit{}) == true && req.Method == http.MethodGet && req.URL.Path == "/mutillidae/index.php" && req.URL.RawQuery == "do=toggle-security&page=home.php") {
		return nil, errors.New("state-changing GET action blocked")
	}
	if t.max > 0 && *t.count >= t.max {
		if t.exhausted != nil {
			*t.exhausted = true
		}
		return nil, errors.New("HTTP request budget exhausted")
	}
	*t.count++
	return t.base.RoundTrip(req)
}
func findingRank(status string) int {
	switch status {
	case "confirmed":
		return 3
	case "potential":
		return 2
	case "inconclusive":
		return 1
	default:
		return 0
	}
}
func findingKey(f Finding) string {
	u, err := url.Parse(f.URL)
	if err != nil {
		return f.RuleID + "|" + f.URL
	}
	u.RawQuery = ""
	u.Fragment = ""
	class := strings.ToLower(strings.TrimSpace(f.VulnerabilityID))
	if class == "" {
		class = strings.ToLower(f.RuleID)
	}
	switch class {
	case "php-version-header", "php-header-workflow", "php-version-disclosure", "php.technology_disclosure":
		class = "php.technology_disclosure"
	case "phpinfo-exposed", "phpinfo-workflow", "phpinfo-verified", "phpinfo-signature-v010", "php.configuration_exposure":
		class = "php.configuration_exposure"
	}
	// The same logical file inclusion endpoint may appear as /fi/ and /fi/?page=x.
	return class + "|GET|" + strings.ToLower(u.Scheme+"://"+u.Host) + u.Path + "|" + f.Parameter
}

// approvedLocalUploadFixture is deliberately NOT a general upload bypass.
// Only the bundled harmless fixed-name POST checks on loopback are permitted.
func approvedLocalUploadFixture(def workflow.Definition, u *url.URL, req contract.Request) bool {
	if def.ID != "approved-upload-public-retrieval" && def.ID != "approved-upload-public-retrieval-secure" {
		return false
	}
	if !(u.Hostname() == "localhost" || net.ParseIP(u.Hostname()) != nil && net.ParseIP(u.Hostname()).IsLoopback()) {
		return false
	}
	expected := "/upload-vulnerable/upload.php"
	if def.ID == "approved-upload-public-retrieval-secure" {
		expected = "/upload-secure/upload.php"
	}
	if u.Path != expected || u.RawQuery != "" || req.Header != "Content-Type" || req.HeaderValue != "multipart/form-data; boundary=VULNORA_BOUNDARY_SAFE_2026" {
		return false
	}
	return req.Method == http.MethodPost && strings.Contains(req.Body, `filename="vulnora-proof.txt"`) && strings.Contains(req.Body, "VULNORA_UPLOAD_PROOF_SAFE_2026") && len(req.Body) < 1024
}

// reflectionContextResult inspects an inert, non-executable HTML metacharacter
// sentinel. It never treats raw markup as proof of script execution and avoids
// storing response bodies or supplied values in exported evidence.
func reflectionContextResult(body, token string) string {
	marker := token + "<vulnora-check>"
	if strings.Contains(body, marker) {
		return "inert HTML metacharacters returned without escaping; context and XSS execution unverified"
	}
	if strings.Contains(body, token+"&lt;vulnora-check&gt;") || strings.Contains(body, token+"&#60;vulnora-check&#62;") || strings.Contains(body, token+"&#x3c;vulnora-check&#x3e;") {
		return "HTML metacharacters appear escaped; XSS execution not established"
	}
	return "benign marker reflected but HTML context or sanitization is indeterminate; XSS execution not established"
}

// declaredBasis marks findings whose workflow declared its own CWE or OWASP.
func declaredBasis(f *workflow.Finding) string {
	if f.CWE != "" || f.OWASP != "" {
		return assessment.WorkflowDeclaredBasis
	}
	return ""
}
