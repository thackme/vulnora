package verification

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"net/url"
	"regexp"
	"strings"
)

// GenericSQLGet evaluates only read-only, bounded boolean controls. It makes no
// claim of exploitability: a stable differential is an observation requiring review.
// The scanner supplies a scope-enforced transport and counts every request.
func GenericSQLGet(s contract.Step, values map[string]any, fetch contract.Fetch, ctx context.Context) (any, error) {
	diag := contract.SQLGETDiagnostics{Outcome: "inconclusive", Reason: "baseline unavailable or invalid"}
	defer func() { contract.PublishSQLGETDiagnostics(ctx, diag) }()
	if s.FalseHTTPStatus != 0 && (s.FalseHTTPStatus != 404 || s.RegionTag != "" || s.ReflectionPrefix != "") {
		return nil, errors.New("invalid bounded SQL false HTTP status configuration")
	}
	baseline, ok := values[s.Input].(contract.Response)
	if !ok || baseline.Method != "GET" || baseline.Status != 200 || len(baseline.Body) > 1024*1024 {
		return false, nil
	}
	diag.BaselineHTTPStatus = baseline.Status

	u, err := url.Parse(baseline.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.Host == "" {
		return nil, errors.New("invalid SQL baseline URL")
	}
	if !regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,63}$`).MatchString(s.Parameter) {
		return nil, errors.New("invalid SQL parameter")
	}
	q := u.Query()
	base := q.Get(s.Parameter)
	if len(base) > 64 || strings.ContainsAny(base, "\x00\r\n") {
		diag.Reason = "baseline parameter invalid or exceeds limit"
		return false, nil
	}
	if base == "" {
		base = "1"
	}
	// Fixed, non-destructive boolean conditions; do not accept workflow-defined SQL.
	// Start with the traditional quoted controls for backward compatibility.
	// A numeric-only endpoint may reject these as invalid input (HTTP 422).
	trueValue := base + "' AND '1'='1"
	falseValue := base + "' AND '1'='2"
	diag.ControlStyle = "quoted"
	if len(trueValue) > 96 {
		diag.Reason = "boolean control exceeds length limit"
		return false, nil
	}
	request := func(value string, allowFalseStatus bool) (contract.Response, error) {
		diag.RequestsAttempted++
		copyURL := *u
		query := copyURL.Query()
		query.Set(s.Parameter, value)
		copyURL.RawQuery = query.Encode()
		response, err := fetch(ctx, copyURL.String())
		if err != nil {
			return contract.Response{}, err
		}
		if response.Status != 200 && !(allowFalseStatus && s.FalseHTTPStatus == 404 && response.Status == 404) {
			return contract.Response{}, &contract.SQLControlFailure{Kind: "http_status", Status: response.Status}
		}
		if response.Method != "GET" || len(response.Body) > 1024*1024 {
			return contract.Response{}, &contract.SQLControlFailure{Kind: "invalid_response"}
		}
		returned, err := url.Parse(response.URL)
		if err != nil || returned.Scheme != u.Scheme || returned.Host != u.Host || returned.EscapedPath() != u.EscapedPath() {
			return contract.Response{}, &contract.SQLControlFailure{Kind: "scope"}
		}
		if allowFalseStatus && response.Status == 404 {
			lowered := strings.ToLower(response.Body)
			if len(response.Body) == 0 || strings.Contains(lowered, `type="password"`) || strings.Contains(lowered, `type='password'`) {
				return contract.Response{}, &contract.SQLControlFailure{Kind: "invalid_response"}
			}
		}
		return response, nil
	}
	// Retain a safe failure class and stage while preserving the detailed
	// transport error for the execution layer (never serialize its raw text).
	fail := func(stage string, err error) {
		diag.FailureStage = stage
		diag.FailureClass = "transport"
		var classified *contract.SQLControlFailure
		if errors.As(err, &classified) {
			diag.FailureClass = classified.Kind
			if classified.Status >= 100 && classified.Status <= 599 {
				diag.FailureHTTPStatus = classified.Status
			}
		}
		diag.Reason = stage + " control failed (" + diag.FailureClass + ")"
	}
	// Repeat normal controls to reject response instability and transient behavior.
	original, err := request(base, false)
	if err != nil {
		fail("baseline", err)
		return nil, err
	}
	truthA, err := request(trueValue, false)
	if err != nil {
		// A rejected *input format* is not a scanner/transport failure. For a
		// numeric baseline, try one fixed numeric boolean pair instead. Never
		// retry permission failures, redirects, server faults, or budget errors.
		var failure *contract.SQLControlFailure
		if errors.As(err, &failure) && failure.Kind == "http_status" && failure.Status == 422 {
			diag.RejectedStyleHTTPStatus = 422
			if regexp.MustCompile(`^[0-9]{1,16}$`).MatchString(base) {
				trueValue = base + " AND 1=1"
				falseValue = base + " AND 1=2"
				diag.ControlStyle = "numeric"
				truthA, err = request(trueValue, false)
			}
			if err != nil {
				// Input-format rejection is an inconclusive parameter assessment.
				// Preserve its HTTP status in the diagnostic, but do not make the
				// entire otherwise-successful scan partial.
				var rejected *contract.SQLControlFailure
				if errors.As(err, &rejected) && rejected.Kind == "http_status" && rejected.Status == 422 {
					fail("true_first", err)
					return false, nil
				}
			}
		}
		if err != nil {
			fail("true_first", err)
			return nil, err
		}
	}
	falseA, err := request(falseValue, s.FalseHTTPStatus == 404)
	if err != nil {
		fail("false_first", err)
		var rejected *contract.SQLControlFailure
		if errors.As(err, &rejected) && rejected.Kind == "http_status" && rejected.Status == 422 {
			return false, nil
		}
		return nil, err
	}
	truthB, err := request(trueValue, false)
	if err != nil {
		fail("true_second", err)
		return nil, err
	}
	falseB, err := request(falseValue, s.FalseHTTPStatus == 404)
	if err != nil {
		fail("false_second", err)
		return nil, err
	}
	// A configured false-branch 404 is a status observation only. All controls
	// remain bounded by the existing scoped transport, redirect policy and budget.
	// This deliberately never asserts SQL exploitability or a confirmed finding.
	if s.FalseHTTPStatus == 404 {
		return compareSQLFalseHTTP404(baseline, original, truthA, truthB, falseA, falseB, trueValue, falseValue, &diag), nil
	}
	// Remove only the supplied query strings, so pure reflection cannot act as proof.
	normalize := func(body string) string {
		return normalizeSQLReflections(body, trueValue, falseValue)
	}
	a, b, c, d, e := normalize(baseline.Body), normalize(original.Body), normalize(truthA.Body), normalize(falseA.Body), normalize(truthB.Body)
	f := normalize(falseB.Body)
	fingerprint := func(body string) string { h := sha256.Sum256([]byte(body)); return hex.EncodeToString(h[:]) }
	diag.BaselineSHA256 = fingerprint(a)
	diag.ControlSHA256 = []string{fingerprint(b), fingerprint(c), fingerprint(d), fingerprint(e), fingerprint(f)}
	diag.ControlHTTPStatuses = []int{original.Status, truthA.Status, falseA.Status, truthB.Status, falseB.Status}
	diag.BaselineStable = a != "" && a == b
	diag.TrueControlsRepeatable = c == e
	diag.FalseControlsRepeatable = d == f
	diag.TruePreservesBaseline = a == c
	diag.FalseDiffersFromBaseline = a != d
	diag.RepeatableTrueFalseDifference =
		diag.BaselineStable &&
			diag.TrueControlsRepeatable &&
			diag.FalseControlsRepeatable &&
			c != d

	diag.DifferentialObserved =
		diag.RepeatableTrueFalseDifference &&
			diag.TruePreservesBaseline &&
			diag.FalseDiffersFromBaseline
	if diag.BaselineStable && diag.TrueControlsRepeatable && diag.FalseControlsRepeatable {
		diag.Outcome = "not_observed"
	}
	if diag.DifferentialObserved {
		diag.Outcome = "observed"
	}
	switch {
	case a == "":
		diag.Reason = "empty baseline response"
	case !diag.BaselineStable:
		diag.Reason = "baseline response not stable"
	case !diag.TrueControlsRepeatable || !diag.FalseControlsRepeatable:
		diag.Reason = "boolean control responses not repeatable"
	case c == d:
		diag.Reason = "true and false controls produced equivalent responses"
	case a != c:
		diag.Reason = "true control did not preserve baseline behavior"
	default:
		diag.Reason = "repeatable boolean differential observed; SQL injection not independently confirmed"
	}
	if s.RegionTag != "" {
		region := CompareSQLRegions(
			SQLRegionRule{
				Tag:              s.RegionTag,
				ReflectionPrefix: s.ReflectionPrefix,
			},
			SQLRegionSample{Status: baseline.Status, Body: baseline.Body},
			SQLRegionSample{Status: original.Status, Body: original.Body},
			SQLRegionSample{Status: truthA.Status, Body: truthA.Body},
			SQLRegionSample{Status: truthB.Status, Body: truthB.Body},
			SQLRegionSample{Status: falseA.Status, Body: falseA.Body},
			SQLRegionSample{Status: falseB.Status, Body: falseB.Body},
		)

		diag.Outcome = region.Outcome
		diag.Reason = region.Reason
		diag.BaselineStable = region.BaselineStable
		diag.TrueControlsRepeatable = region.TrueRepeatable
		diag.FalseControlsRepeatable = region.FalseRepeatable
		diag.TruePreservesBaseline = region.BaselineEqualsTrue
		diag.FalseDiffersFromBaseline =
			region.BaselineEqualsTrue && region.TrueDiffersFalse
		diag.RepeatableTrueFalseDifference =
			region.BaselineStable &&
				region.TrueRepeatable &&
				region.FalseRepeatable &&
				region.TrueDiffersFalse
		diag.DifferentialObserved = region.DifferentialObserved

		return region.DifferentialObserved, nil
	}
	return diag.DifferentialObserved, nil
}
