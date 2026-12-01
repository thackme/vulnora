// Package contract defines stable operation inputs and results shared by workflow packages.
package contract

import (
	"context"
	"errors"
	"net/http"
	"time"

    "github.com/YOUR_USERNAME/php-assessment/internal/r6sqlite"
)

type Response struct {
	URL         string
	Method      string
	Status      int
	Headers     http.Header
	Body        string
	AuthContext string    // context identifier only; no credential material
	ObservedAt  time.Time // response received; monotonic clock retained in-process
}
type Fetch func(context.Context, string) (Response, error)
type Request struct{ Method, URL, Header, HeaderValue, Body, AuthContext, Purpose string }
type RequestFetch func(context.Context, Request) (Response, error)
type requestContextKey struct{}

func WithRequestFetch(ctx context.Context, fn RequestFetch) context.Context {
	return context.WithValue(ctx, requestContextKey{}, fn)
}
func RequestFetcher(ctx context.Context) (RequestFetch, error) {
	fn, ok := ctx.Value(requestContextKey{}).(RequestFetch)
	if !ok || fn == nil {
		return nil, errors.New("HTTP request transport not configured")
	}
	return fn, nil
}

// PolicyDecision is a diagnostic judgment against an explicitly supplied application policy.
// It does not assert that a cookie represents a verified identity.
type PolicyDecision struct {
	Outcome              string
	ExpectedAccess       string
	ResourceURL          string
	LowerContext         string
	AuthorizedContext    string
	LowerStatus          int
	AuthorizedStatus     int
	LowerBodySHA256      string
	AuthorizedBodySHA256 string
}

// IdentityProof records a positive application-defined identity assertion.
// It is scoped to its configured request context and does not represent cryptographic identity.
type IdentityProof struct {
	Verified        bool
	Assurance       string // set by the operation, never by a workflow
	Context         string
	Endpoint        string
	Status          int
	AnonymousStatus int
	ResponseSHA256  string
	AnonymousSHA256 string
}

type TimeoutDecision struct {
	Outcome                    string // secure, violation_candidate, inconclusive
	Reason                     string
	Mode                       string
	PolicySeconds              int
	ElapsedSeconds             float64
	BeforeStatus, AfterStatus  int
	IntermediateStatus         int
	IntermediateElapsedSeconds float64
	ResourceURL, AuthContext   string
}

// ChainToken is a bounded lab-only intermediate value. Never serialize its Value.
type ChainToken struct {
	Value    string
	Verified bool
}

// ChainProof describes two distinct, controlled weakness proofs without claiming
// generalized compromise or an automatically exploitable production chain.
// SemanticSQLProof is a bounded read-only observation, never a vulnerability confirmation.
// Four response records are ordered known, true, false, absent. No response bodies are stored.
type SemanticSQLProof struct {
	Observed bool
	Counts   []int
	Digests  []string
	Reason   string
}

type ChainProof struct {
	StageOneVerified bool
	StageTwoVerified bool
	Verified         bool
	Reason           string
}

type Step struct {
	Seconds          int    `json:"seconds,omitempty"`
	Mode             string `json:"mode,omitempty"`
	Status           int    `json:"status,omitempty"`
	Method           string `json:"method,omitempty"`
	Body             string `json:"body,omitempty"`
	BodyInput        string `json:"body_input,omitempty"`
	AuthContext      string `json:"auth_context,omitempty"`
	Use              string `json:"use"`
	SaveAs           string `json:"save_as"`
	Path             string `json:"path,omitempty"`
	Input            string `json:"input,omitempty"`
	Header           string `json:"header,omitempty"`
	Value            string `json:"value,omitempty"`
	Parameter        string `json:"parameter,omitempty"`
	RegionTag        string `json:"region_tag,omitempty"`
	ReflectionPrefix string `json:"reflection_prefix,omitempty"`
	FalseHTTPStatus  int    `json:"false_http_status,omitempty"`
	Baseline         string `json:"baseline,omitempty"`
	DenyMarker       string `json:"deny_marker,omitempty"`
	ExpectedAccess   string `json:"expected_access,omitempty"`
	TestedProof      string `json:"tested_proof,omitempty"`
	ReferenceProof   string `json:"reference_proof,omitempty"`
}
type Operation func(Step, map[string]any, Fetch, context.Context) (any, error)
type Registry map[string]Operation

// ValidationDiagnostic conveys an outcome without retaining response data.
type ValidationDiagnostic struct {
	Outcome string `json:"outcome"`
	Reason  string `json:"reason"`
}
type validationSinkKey struct{}

func WithValidationSink(ctx context.Context, sink func(ValidationDiagnostic)) context.Context {
	return context.WithValue(ctx, validationSinkKey{}, sink)
}

func PublishValidationDiagnostic(ctx context.Context, outcome, reason string) {
	if sink, ok := ctx.Value(validationSinkKey{}).(func(ValidationDiagnostic)); ok && sink != nil {
		sink(ValidationDiagnostic{Outcome: outcome, Reason: reason})
	}
}

// SQLGETDiagnostics contains only metadata about bounded GET controls; never
// include response bodies, request input values, or session credentials.
type SQLGETDiagnostics struct {
	Outcome                       string   `json:"outcome"`
	ControlStyle                  string   `json:"control_style,omitempty"`
	RejectedStyleHTTPStatus       int      `json:"rejected_style_http_status,omitempty"`
	Reason                        string   `json:"reason"`
	BaselineStable                bool     `json:"baseline_stable"`
	TrueControlsRepeatable        bool     `json:"true_controls_repeatable"`
	FalseControlsRepeatable       bool     `json:"false_controls_repeatable"`
	DifferentialObserved          bool     `json:"differential_observed"`
	TruePreservesBaseline         bool     `json:"true_preserves_baseline"`
	FalseDiffersFromBaseline      bool     `json:"false_differs_from_baseline"`
	RepeatableTrueFalseDifference bool     `json:"repeatable_true_false_difference"`
	BaselineHTTPStatus            int      `json:"baseline_http_status,omitempty"`
	ControlHTTPStatuses           []int    `json:"control_http_statuses,omitempty"`
	BaselineSHA256                string   `json:"baseline_sha256,omitempty"`
	ControlSHA256                 []string `json:"control_sha256,omitempty"`
	RequestsAttempted             int      `json:"requests_attempted"`
	FailureStage                  string   `json:"failure_stage,omitempty"`
	FailureClass                  string   `json:"failure_class,omitempty"`
	FailureHTTPStatus             int      `json:"failure_http_status,omitempty"`
	BaselineMarkerMatched         bool     `json:"baseline_marker_matched,omitempty"`
}

// SQLControlFailure carries only safe classification metadata across transport
// boundaries. It must never include raw URLs, queries, cookies or response bodies.
type SQLControlFailure struct {
	Kind   string
	Status int
}

func (e *SQLControlFailure) Error() string {
	if e == nil {
		return "SQL GET control failed"
	}
	switch e.Kind {
	case "redirect":
		return "SQL GET control redirected"
	case "http_status":
		return "SQL GET control returned non-success HTTP status"
	case "transport":
		return "SQL GET control transport failed"
	case "scope":
		return "SQL GET control rejected by safety scope"
	case "response_read":
		return "SQL GET control response could not be read"
	case "budget":
		return "SQL GET control request budget exhausted"
	default:
		return "SQL GET control failed"
	}
}

type sqlGETSinkKey struct{}

func WithSQLGETSink(ctx context.Context, sink func(SQLGETDiagnostics)) context.Context {
	return context.WithValue(ctx, sqlGETSinkKey{}, sink)
}
func PublishSQLGETDiagnostics(ctx context.Context, data SQLGETDiagnostics) {
	if sink, ok := ctx.Value(sqlGETSinkKey{}).(func(SQLGETDiagnostics)); ok && sink != nil {
		sink(data)
	}
}

// SQLPOSTSettings is in-memory-only, per approved read-only form. Never serialize.
type SQLPOSTSettings struct {
	Action, Page, Parameter, Baseline, Marker, DenyMarker, ControlStyle string
	Fields                                                              map[string]string
}
type sqlPOSTSettingsKey struct{}

func WithSQLPOSTSettings(ctx context.Context, v SQLPOSTSettings) context.Context {
	return context.WithValue(ctx, sqlPOSTSettingsKey{}, v)
}
func SQLPOSTSettingsFrom(ctx context.Context) (SQLPOSTSettings, bool) {
	v, ok := ctx.Value(sqlPOSTSettingsKey{}).(SQLPOSTSettings)
	return v, ok
}

// R6SQLiteSettings is supplied only by scanner after approval and budget checks.
type R6SQLiteSettings struct {
    Target string
    LabDir string
    Timeout time.Duration
}
type r6SQLiteContextKey struct{}
type r6SQLiteSinkKey struct{}
func WithR6SQLiteSettings(ctx context.Context, settings R6SQLiteSettings) context.Context {
    return context.WithValue(ctx, r6SQLiteContextKey{}, settings)
}
func R6SQLiteSettingsFrom(ctx context.Context) (R6SQLiteSettings, bool) {
    settings, ok := ctx.Value(r6SQLiteContextKey{}).(R6SQLiteSettings)
    return settings, ok
}
func WithR6SQLiteSink(ctx context.Context, sink func(r6sqlite.Evidence)) context.Context {
    return context.WithValue(ctx, r6SQLiteSinkKey{}, sink)
}
func PublishR6SQLiteEvidence(ctx context.Context, ev r6sqlite.Evidence) {
    if sink, ok := ctx.Value(r6SQLiteSinkKey{}).(func(r6sqlite.Evidence)); ok && sink != nil {
        sink(ev)
    }
}
