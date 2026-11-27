package verification

import (
	"context"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"net/url"
	"testing"
)

func TestPHPSQLBooleanProofRejectsMalformedAndFalsePositives(t *testing.T) {
	base := "http://127.0.0.1:8080/sql-vulnerable.php?item="
	response := func(param, body string) contract.Response {
		return contract.Response{URL: base + url.QueryEscape(param), Method: "GET", Status: 200, Body: body}
	}
	makeValues := func() map[string]any {
		return map[string]any{
			"truth":     response("1 AND 1=1", "VULNORA_SQL_ROW_LAB"),
			"falsity":   response("1 AND 1=2", "VULNORA_SQL_NO_ROW"),
			"reference": response("1", "VULNORA_SQL_ROW_LAB"),
			"absent":    response("99999", "VULNORA_SQL_NO_ROW"),
		}
	}
	s := contract.Step{Input: "truth", Baseline: "falsity", ReferenceProof: "reference", TestedProof: "absent", Parameter: "item", Value: "VULNORA_SQL_ROW_LAB", DenyMarker: "VULNORA_SQL_NO_ROW"}
	check := func(v map[string]any, expected bool, shouldError bool) {
		t.Helper()
		res, err := PHPSQLBooleanProof(s, v, nil, context.Background())
		if (err != nil) != shouldError {
			t.Fatalf("unexpected error: %v", err)
		}
		if !shouldError && res != expected {
			t.Fatalf("got %v expected %v", res, expected)
		}
	}
	check(makeValues(), true, false)
	v := makeValues()
	v["truth"] = response("1 AND 1=1", "VULNORA_SQL_NO_ROW")
	check(v, false, false)
	v = makeValues()
	v["falsity"] = response("1 AND 1=2", "VULNORA_SQL_ROW_LAB")
	check(v, false, false)
	v = makeValues()
	v["truth"] = response("1 OR 1=1", "VULNORA_SQL_ROW_LAB")
	check(v, false, true)
	v = makeValues()
	v["truth"] = contract.Response{URL: "http://different.invalid/sql-vulnerable.php?item=1+AND+1%3D1", Method: "GET", Status: 200, Body: "VULNORA_SQL_ROW_LAB"}
	check(v, false, true)
}
