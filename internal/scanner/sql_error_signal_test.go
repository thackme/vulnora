package scanner

import (
	"strings"
	"testing"
)

func respMap(rs ...Response) map[string]Response {
	m := map[string]Response{}
	for _, r := range rs {
		m[r.URL] = r
	}
	return m
}

func TestSQLErrorDifferentialNamesParameter(t *testing.T) {
	got := sqlErrorSignals(respMap(
		Response{URL: "http://lab.test/item.php?id=1", StatusCode: 200, Body: "row a"},
		Response{URL: "http://lab.test/item.php?id=marker", StatusCode: 500, Body: `<b>Fatal error</b>: Uncaught PDOException: SQLSTATE[HY000]: General error: 1 near "check": syntax error in /var/www/item.php`},
	))
	if len(got) != 1 || got[0].RuleID != "sql-error-differential" || got[0].Parameter != "id" || got[0].Status != "potential" {
		t.Fatalf("unexpected %+v", got)
	}
	if strings.Contains(got[0].Evidence, "/var/www") || strings.Contains(got[0].Evidence, "near") {
		t.Fatalf("error text leaked into evidence: %s", got[0].Evidence)
	}
}

func TestSQLErrorWithoutBaselineIsDisclosureOnly(t *testing.T) {
	got := sqlErrorSignals(respMap(Response{URL: "http://lab.test/list.php", StatusCode: 200, Body: "Warning: mysqli_query(): You have an error in your SQL syntax"}))
	if len(got) != 1 || got[0].RuleID != "sql-error-disclosure" || got[0].VulnerabilityID != "" {
		t.Fatalf("unexpected %+v", got)
	}
}

func TestHiddenErrorFiveHundredIsGenericSignal(t *testing.T) {
	got := sqlErrorSignals(respMap(
		Response{URL: "http://lab.test/item.php?id=1", StatusCode: 200, Body: "ok"},
		Response{URL: "http://lab.test/item.php?id=x", StatusCode: 500, Body: ""},
	))
	if len(got) != 1 || got[0].RuleID != "input-server-error" || got[0].Parameter != "id" || got[0].Severity != "low" {
		t.Fatalf("unexpected %+v", got)
	}
}

func TestNoSignalOnCleanOrUnrelatedResponses(t *testing.T) {
	got := sqlErrorSignals(respMap(
		Response{URL: "http://lab.test/a.php?q=1", StatusCode: 200, Body: "SQL tutorial: learn SELECT statements"},
		Response{URL: "http://lab.test/a.php?q=2", StatusCode: 200, Body: "ok"},
		Response{URL: "http://lab.test/b.php", StatusCode: 500, Body: ""}, // 5xx with no comparison
	))
	if len(got) != 0 {
		t.Fatalf("unexpected %+v", got)
	}
}
