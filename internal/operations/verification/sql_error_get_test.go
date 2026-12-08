package verification

import (
	"context"
	"net/url"
	"strings"
	"testing"

	"github.com/thackme/vulnora/internal/operations/contract"
)

// errGetFetch builds a Fetch that derives its response from the tested value of
// parameter id, so a test can model how a server reacts to an apostrophe.
func errGetFetch(react func(value string) (int, string)) contract.Fetch {
	return func(_ context.Context, address string) (contract.Response, error) {
		u, err := url.Parse(address)
		if err != nil {
			return contract.Response{}, err
		}
		status, body := react(u.Query().Get("id"))
		return contract.Response{Method: "GET", URL: address, Status: status, Body: body}, nil
	}
}

func runErrGet(t *testing.T, react func(value string) (int, string)) (bool, contract.SQLGETDiagnostics) {
	t.Helper()
	var diag contract.SQLGETDiagnostics
	ctx := contract.WithSQLGETSink(context.Background(), func(d contract.SQLGETDiagnostics) { diag = d })
	base := contract.Response{URL: "http://localhost/item?id=1", Method: "GET", Status: 200, Body: "ok"}
	out, err := GenericSQLErrorGet(contract.Step{Input: "base", Parameter: "id"}, map[string]any{"base": base}, errGetFetch(react), ctx)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	observed, _ := out.(bool)
	return observed, diag
}

func oddQuote(v string) bool { return strings.Count(v, "'")%2 == 1 }

func TestSQLErrorGetVulnerable(t *testing.T) {
	// A single apostrophe (odd count) breaks SQL syntax; a balanced pair does not.
	observed, diag := runErrGet(t, func(v string) (int, string) {
		if oddQuote(v) {
			return 500, "You have an error in your SQL syntax; check the manual"
		}
		return 200, "normal result"
	})
	if !observed || diag.Outcome != "observed" || !diag.DifferentialObserved {
		t.Fatalf("expected observed error differential, got observed=%v diag=%+v", observed, diag)
	}
	if strings.Contains(diag.Reason, "localhost") || strings.Contains(diag.Reason, "id=") {
		t.Fatalf("diagnostic reason leaked request detail: %q", diag.Reason)
	}
}

func TestSQLErrorGetNotVulnerable(t *testing.T) {
	observed, diag := runErrGet(t, func(v string) (int, string) { return 200, "normal result" })
	if observed || diag.Outcome != "not_observed" {
		t.Fatalf("expected not_observed, got observed=%v diag=%+v", observed, diag)
	}
}

func TestSQLErrorGetBalancedAlsoErrors(t *testing.T) {
	// Any apostrophe triggers a generic error, even balanced: not quote-specific.
	observed, diag := runErrGet(t, func(v string) (int, string) {
		if strings.Contains(v, "'") {
			return 500, "pdoexception: generic failure"
		}
		return 200, "normal result"
	})
	if observed || diag.Outcome != "inconclusive" {
		t.Fatalf("expected inconclusive when balanced control also errors, got observed=%v diag=%+v", observed, diag)
	}
}

func TestSQLErrorGetBaselineAlreadyErrors(t *testing.T) {
	observed, diag := runErrGet(t, func(v string) (int, string) {
		return 200, "sqlstate[42000]: syntax error already present"
	})
	if observed || diag.Outcome != "inconclusive" || !strings.Contains(diag.Reason, "baseline already") {
		t.Fatalf("expected baseline-already-errors inconclusive, got observed=%v diag=%+v", observed, diag)
	}
}

func TestSQLErrorGetNotRepeatable(t *testing.T) {
	// First quote errors, second does not: not a repeatable signal.
	call := 0
	observed, diag := runErrGet(t, func(v string) (int, string) {
		if oddQuote(v) {
			call++
			if call == 1 {
				return 500, "You have an error in your SQL syntax"
			}
			return 200, "normal result"
		}
		return 200, "normal result"
	})
	if observed || diag.Outcome != "inconclusive" {
		t.Fatalf("expected inconclusive when error not repeatable, got observed=%v diag=%+v", observed, diag)
	}
}

func TestSQLErrorGetRejectsNonGETBaseline(t *testing.T) {
	ctx := context.Background()
	base := contract.Response{URL: "http://localhost/item?id=1", Method: "POST", Status: 200, Body: "ok"}
	out, err := GenericSQLErrorGet(contract.Step{Input: "base", Parameter: "id"}, map[string]any{"base": base}, errGetFetch(func(string) (int, string) { return 200, "" }), ctx)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if observed, _ := out.(bool); observed {
		t.Fatal("non-GET baseline must not be assessed")
	}
}
