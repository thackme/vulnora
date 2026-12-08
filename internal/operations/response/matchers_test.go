package response

import (
	"net/http"
	"testing"

	"github.com/thackme/vulnora/internal/operations/contract"
)

func run(t *testing.T, op contract.Operation, s contract.Step, r contract.Response) bool {
	t.Helper()
	s.Input = "r"
	got, err := op(s, map[string]any{"r": r}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return got.(bool)
}

func TestGenericMatchers(t *testing.T) {
	h := http.Header{}
	h.Set("Server", "Apache/2.4.58 (Ubuntu)")
	ok := contract.Response{Status: 200, Body: "Hello <b>Warning</b>: x on line <b>3</b> content-hash", Headers: h}
	notFound := contract.Response{Status: 404, Body: "content-hash"}
	if !run(t, BodyRegex, contract.Step{Value: `on line <b>[0-9]+</b>`}, ok) {
		t.Error("body_regex")
	}
	if !run(t, HeaderRegex, contract.Step{Header: "Server", Value: `Apache/2\.4\.[0-9]+`}, ok) {
		t.Error("header_regex")
	}
	if !run(t, BodyContainsAny, contract.Step{Value: "nope || CONTENT-HASH"}, ok) || run(t, BodyContainsAny, contract.Step{Value: "content-hash"}, notFound) {
		t.Error("body_contains_any")
	}
	if !run(t, BodyContainsAll, contract.Step{Value: "hello || content-hash"}, ok) || run(t, BodyContainsAll, contract.Step{Value: "hello || missing"}, ok) {
		t.Error("body_contains_all")
	}
	if !run(t, StatusIn, contract.Step{Value: "301, 200"}, ok) || run(t, StatusIn, contract.Step{Value: "200"}, notFound) {
		t.Error("status_in")
	}
	if _, err := CompilePattern(string(make([]byte, 300))); err == nil {
		t.Error("long pattern accepted")
	}
}
