package verification

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// GenericSQLPost runs only against a scanner-approved read-only POST form.
// Fixed controls, no workflow-supplied SQL and no data extraction.
func GenericSQLPost(step contract.Step, values map[string]any, _ contract.Fetch, ctx context.Context) (any, error) {
	diag := contract.SQLGETDiagnostics{Outcome: "inconclusive", Reason: "POST controls were not executed"}
	defer func() { contract.PublishSQLGETDiagnostics(ctx, diag) }()
	settings, ok := contract.SQLPOSTSettingsFrom(ctx)
	if !ok || settings.Parameter != step.Parameter || settings.Baseline == "" || len(settings.Baseline) > 64 || !regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,63}$`).MatchString(step.Parameter) {
		return false, nil
	}
	source, ok := values[step.Input].(contract.Response)
	if !ok || source.Method != "GET" || source.Status != 200 {
		diag.Reason = "POST form page unavailable"
		return false, nil
	}
	u, err := url.Parse(settings.Action)
	if err != nil || u.User != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, errors.New("invalid approved POST action")
	}
	getURL, err := url.Parse(source.URL)
	if err != nil || u.Scheme != getURL.Scheme || u.Host != getURL.Host || source.URL != settings.Page {
		return nil, errors.New("POST form action differs from approved page")
	}
	post, err := contract.RequestFetcher(ctx)
	if err != nil {
		return nil, err
	}
	base := settings.Baseline
	trueVal := base + "' AND '1'='1"
	falseVal := base + "' AND '1'='2"
	if settings.ControlStyle == "numeric" {
		if !regexp.MustCompile(`^[0-9]{1,12}$`).MatchString(base) {
			diag.Reason = "numeric POST control requires a numeric baseline"
			return false, nil
		}
		trueVal = base + " AND 1=1"
		falseVal = base + " AND 1=2"
	}
	if len(trueVal) > 96 {
		diag.Reason = "POST boolean control exceeds limit"
		return false, nil
	}
	send := func(v string) (contract.Response, error) {
		form := url.Values{}
		for k, value := range settings.Fields {
			form.Set(k, value)
		}
		form.Set(step.Parameter, v)
		diag.RequestsAttempted++
		r, e := post(ctx, contract.Request{Method: http.MethodPost, URL: settings.Action, Header: "Content-Type", HeaderValue: "application/x-www-form-urlencoded", Body: form.Encode(), Purpose: "sql_post_read_only"})
		if e != nil {
			return r, e
		}
		if r.Status != 200 || r.Method != "POST" || len(r.Body) > 1024*1024 {
			return r, errors.New("POST control returned unexpected status, method or size")
		}
		ru, e := url.Parse(r.URL)
		if e != nil || ru.Scheme != u.Scheme || ru.Host != u.Host || ru.EscapedPath() != u.EscapedPath() {
			return r, errors.New("POST control redirected away from approved action")
		}
		return r, nil
	}
	baseline, err := send(base)
	if err != nil {
		diag.Reason = "POST baseline request failed"
		return nil, err
	}
	diag.BaselineHTTPStatus = baseline.Status
	if !strings.Contains(baseline.Body, settings.Marker) || (settings.DenyMarker != "" && strings.Contains(baseline.Body, settings.DenyMarker)) {
		diag.Reason = "configured POST baseline requirements not satisfied"
		return false, nil
	}
	diag.BaselineMarkerMatched = true
	original, err := send(base)
	if err != nil {
		diag.Reason = "POST baseline repeat failed"
		return nil, err
	}
	truthA, err := send(trueVal)
	if err != nil {
		diag.Reason = "POST first true control failed"
		return nil, err
	}
	falseA, err := send(falseVal)
	if err != nil {
		diag.Reason = "POST first false control failed"
		return nil, err
	}
	truthB, err := send(trueVal)
	if err != nil {
		diag.Reason = "POST second true control failed"
		return nil, err
	}
	falseB, err := send(falseVal)
	if err != nil {
		diag.Reason = "POST second false control failed"
		return nil, err
	}
	normalize := func(body string) string {
		return normalizeSQLReflections(body, trueVal, falseVal)
	}
	a, b, c, d, e, f := normalize(baseline.Body), normalize(original.Body), normalize(truthA.Body), normalize(falseA.Body), normalize(truthB.Body), normalize(falseB.Body)
	digest := func(x string) string { h := sha256.Sum256([]byte(x)); return hex.EncodeToString(h[:]) }
	diag.BaselineSHA256 = digest(a)
	diag.ControlSHA256 = []string{digest(b), digest(c), digest(d), digest(e), digest(f)}
	diag.ControlHTTPStatuses = []int{original.Status, truthA.Status, falseA.Status, truthB.Status, falseB.Status}
	diag.BaselineStable = a != "" && a == b
	diag.TrueControlsRepeatable = c == e
	diag.FalseControlsRepeatable = d == f
	diag.DifferentialObserved = diag.BaselineStable && diag.TrueControlsRepeatable && diag.FalseControlsRepeatable && a == c && a != d
	if diag.BaselineStable && diag.TrueControlsRepeatable && diag.FalseControlsRepeatable {
		diag.Outcome = "not_observed"
	}
	if diag.DifferentialObserved {
		diag.Outcome = "observed"
	}
	switch {
	case a == "":
		diag.Reason = "empty POST baseline"
	case !diag.BaselineStable:
		diag.Reason = "POST baseline not stable"
	case !diag.TrueControlsRepeatable || !diag.FalseControlsRepeatable:
		diag.Reason = "POST boolean controls not repeatable"
	case c == d:
		diag.Reason = "POST true and false responses equivalent"
	case a != c:
		diag.Reason = "POST true control did not preserve baseline"
	default:
		diag.Reason = "repeatable POST boolean differential observed; SQL injection not independently confirmed"
	}
	return diag.DifferentialObserved, nil
}
