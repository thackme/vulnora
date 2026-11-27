package verification

import (
	"crypto/sha256"
	"encoding/hex"

	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
)

// compareSQLFalseHTTP404 only records a repeatable, workflow-authorized HTTP
// status differential. A 404 may originate from routing, validation, or WAF
// behavior: it is NEVER proof of SQL injection or confirmed exploitability.
func compareSQLFalseHTTP404(baseline, original, trueA, trueB, falseA, falseB contract.Response, trueValue, falseValue string, diag *contract.SQLGETDiagnostics) bool {
	normalize := func(body string) string { return normalizeSQLReflections(body, trueValue, falseValue) }
	a, b := normalize(baseline.Body), normalize(original.Body)
	c, d := normalize(trueA.Body), normalize(trueB.Body)
	e, f := normalize(falseA.Body), normalize(falseB.Body)
	digest := func(v string) string { h := sha256.Sum256([]byte(v)); return hex.EncodeToString(h[:]) }
	diag.BaselineSHA256 = digest(a)
	diag.ControlSHA256 = []string{digest(b), digest(c), digest(e), digest(d), digest(f)}
	diag.ControlHTTPStatuses = []int{original.Status, trueA.Status, falseA.Status, trueB.Status, falseB.Status}
	diag.BaselineStable = a != "" && a == b && baseline.Status == 200 && original.Status == 200
	diag.TrueControlsRepeatable = c != "" && c == d && trueA.Status == 200 && trueB.Status == 200
	diag.FalseControlsRepeatable = e != "" && e == f && falseA.Status == 404 && falseB.Status == 404
	diag.TruePreservesBaseline = a == c && diag.BaselineStable
	diag.FalseDiffersFromBaseline = diag.FalseControlsRepeatable && (baseline.Status != falseA.Status)
	diag.RepeatableTrueFalseDifference = diag.BaselineStable && diag.TrueControlsRepeatable && diag.FalseControlsRepeatable && diag.TruePreservesBaseline
	diag.DifferentialObserved = diag.RepeatableTrueFalseDifference && diag.FalseDiffersFromBaseline
	if !diag.BaselineStable || !diag.TrueControlsRepeatable || !diag.FalseControlsRepeatable {
		diag.Outcome = "inconclusive"
		diag.Reason = "configured HTTP status controls not repeatable"
		return false
	}
	if !diag.TruePreservesBaseline {
		diag.Outcome = "not_observed"
		diag.Reason = "true HTTP control did not preserve normalized baseline"
		return false
	}
	if !diag.DifferentialObserved {
		diag.Outcome = "not_observed"
		diag.Reason = "configured HTTP status differential not observed"
		return false
	}
	// Avoid implying evidence of SQL semantics: stable 404 can also come from filtering.
	diag.Outcome = "observed"
	diag.Reason = "repeatable configured HTTP 404 false-branch difference; cause and SQL exploitability unverified"
	return true
}
