package verification

import (
	"context"
	"errors"
	"net/url"
	"regexp"
	"strings"

	"github.com/thackme/vulnora/internal/operations/contract"
)

// sqlErrorSignatures matches database error text that appears when a single
// quote breaks SQL syntax. The list is intentionally specific (named drivers
// and error codes) to avoid matching the word "error" in ordinary pages.
var sqlErrorSignatures = regexp.MustCompile(`(?i)(` +
	`you have an error in your sql syntax|` +
	`warning:\s*mysql|mysqli?_|mysqlsyntaxerrorexception|` +
	`unclosed quotation mark after the character string|` +
	`microsoft ole db provider for sql server|odbc sql server driver|` +
	`postgresql query failed|pg_query|syntax error at or near|pg::syntaxerror|` +
	`ora-\d{5}|quoted string not properly terminated|` +
	`sqlite_error|sqlite3?\.operationalerror|sql logic error|unrecognized token|` +
	`pdoexception|sqlstate\[|` +
	`unterminated quoted string|incorrect syntax near` +
	`)`)

// GenericSQLErrorGet is a bounded, read-only error-based SQL injection check.
// It appends a single apostrophe to one GET parameter and looks for a database
// error signature that (a) is absent from the unmodified baseline and (b)
// disappears when the quote is balanced with a second apostrophe. That pattern
// shows the input reaches a SQL string unescaped. It extracts no data, sends no
// boolean/UNION logic, and uses GET only. The scanner supplies a scope-enforced
// transport and counts every request. A positive result is an observation that
// requires review, never a claim of data compromise.
func GenericSQLErrorGet(s contract.Step, values map[string]any, fetch contract.Fetch, ctx context.Context) (any, error) {
	diag := contract.SQLGETDiagnostics{Outcome: "inconclusive", Reason: "baseline unavailable or invalid", ControlStyle: "error_apostrophe"}
	defer func() { contract.PublishSQLGETDiagnostics(ctx, diag) }()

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
	base := u.Query().Get(s.Parameter)
	if len(base) > 64 || strings.ContainsAny(base, "\x00\r\n") {
		diag.Reason = "baseline parameter invalid or exceeds limit"
		return false, nil
	}
	if base == "" {
		base = "1"
	}

	quoted := base + "'"
	balanced := base + "''"
	if len(balanced) > 96 {
		diag.Reason = "control exceeds length limit"
		return false, nil
	}

	request := func(value string) (contract.Response, error) {
		diag.RequestsAttempted++
		copyURL := *u
		q := copyURL.Query()
		q.Set(s.Parameter, value)
		copyURL.RawQuery = q.Encode()
		resp, err := fetch(ctx, copyURL.String())
		if err != nil {
			return contract.Response{}, err
		}
		// The variant may legitimately return a non-200 error page; only the
		// transport, method, scope and size are enforced here.
		if resp.Method != "GET" || len(resp.Body) > 1024*1024 {
			return contract.Response{}, &contract.SQLControlFailure{Kind: "invalid_response"}
		}
		returned, perr := url.Parse(resp.URL)
		if perr != nil || returned.Scheme != u.Scheme || returned.Host != u.Host || returned.EscapedPath() != u.EscapedPath() {
			return contract.Response{}, &contract.SQLControlFailure{Kind: "scope"}
		}
		return resp, nil
	}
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

	original, err := request(base)
	if err != nil {
		fail("baseline", err)
		return nil, err
	}
	// If the unmodified parameter already yields a SQL error, our input did not
	// cause it; this is a pre-existing condition for the passive detector, not a
	// confirmation here.
	baseHasError := sqlErrorSignatures.MatchString(original.Body)
	diag.BaselineStable = original.Status == 200 && !baseHasError
	if baseHasError {
		diag.Outcome = "inconclusive"
		diag.Reason = "baseline already contains a SQL error signature; input did not introduce it"
		return false, nil
	}

	quoteA, err := request(quoted)
	if err != nil {
		fail("quote_first", err)
		return nil, err
	}
	quoteB, err := request(quoted)
	if err != nil {
		fail("quote_second", err)
		return nil, err
	}
	balancedResp, err := request(balanced)
	if err != nil {
		fail("balanced", err)
		return nil, err
	}

	quoteErrorA := sqlErrorSignatures.MatchString(quoteA.Body)
	quoteErrorB := sqlErrorSignatures.MatchString(quoteB.Body)
	balancedError := sqlErrorSignatures.MatchString(balancedResp.Body)

	diag.ControlHTTPStatuses = []int{original.Status, quoteA.Status, quoteB.Status, balancedResp.Status}
	diag.TrueControlsRepeatable = quoteErrorA == quoteErrorB

	switch {
	case !diag.TrueControlsRepeatable:
		diag.Outcome = "inconclusive"
		diag.Reason = "SQL error signature was not repeatable across quote controls"
	case !quoteErrorA:
		diag.Outcome = "not_observed"
		diag.Reason = "a single quote did not produce a SQL error signature"
	case balancedError:
		// Both the single quote and the balanced control error: the error is not
		// specific to broken quoting, so do not claim a SQL-syntax differential.
		diag.Outcome = "inconclusive"
		diag.Reason = "balanced control also errored; error is not specific to quote syntax"
	default:
		diag.Outcome = "observed"
		diag.DifferentialObserved = true
		diag.TruePreservesBaseline = true
		diag.FalseDiffersFromBaseline = true
		diag.RepeatableTrueFalseDifference = true
		diag.Reason = "a single quote produced a repeatable SQL error that a balanced quote removed; SQL injection not independently confirmed (no data extracted)"
	}
	return diag.DifferentialObserved, nil
}
