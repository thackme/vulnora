package operations

import (
	"context"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"net/http"
	"strings"
	"testing"
)

func TestV010ReusableOperations(t *testing.T) {
	reg := DefaultRegistry()
	ctx := context.Background()
	fetch := func(_ context.Context, raw string) (contract.Response, error) {
		return contract.Response{URL: raw, Status: 200, Headers: http.Header{"Content-Type": []string{"text/html; charset=utf-8"}, "X-Powered-By": []string{"PHP/8.5.12"}}, Body: "PHP Version 8.5 phpinfo()"}, nil
	}
	values := map[string]any{"page": contract.Response{URL: "http://127.0.0.1:8080/fi/?page=default.php&flag=1", Status: 200, Headers: http.Header{"Content-Type": []string{"text/html; charset=utf-8"}}, Body: "HELLO"}}
	testCases := []struct {
		name string
		step contract.Step
		want bool
	}{
		{"response.body_not_contains", contract.Step{Input: "page", Value: "secret"}, true},
		{"response.body_not_contains", contract.Step{Input: "page", Value: "hello"}, false},
		{"response.header_exists", contract.Step{Input: "page", Header: "Content-Type"}, true},
		{"response.header_exists", contract.Step{Input: "page", Header: "X-Never"}, false},
		{"response.content_type_is", contract.Step{Input: "page", Value: "text/html"}, true},
		{"response.content_type_is", contract.Step{Input: "page", Value: "application/json"}, false},
	}
	for _, tc := range testCases {
		t.Run(tc.name+"/"+tc.step.Value+tc.step.Header, func(t *testing.T) {
			got, err := reg[tc.name](tc.step, values, fetch, ctx)
			if err != nil || got != tc.want {
				t.Fatalf("got %v err %v, want %v", got, err, tc.want)
			}
		})
	}
	got, err := reg["http.parameter_remove"](contract.Step{Input: "page", Parameter: "page"}, values, fetch, ctx)
	if err != nil || strings.Contains(got.(string), "page=") || !strings.Contains(got.(string), "flag=1") {
		t.Fatalf("parameter_remove: %v, %v", got, err)
	}
	got, err = reg["http.parameter_replace"](contract.Step{Input: "page", Parameter: "page", Value: "canary.txt"}, values, fetch, ctx)
	if err != nil || !strings.Contains(got.(string), "page=canary.txt") {
		t.Fatalf("parameter_replace: %v %v", got, err)
	}
	resp, err := reg["http.get"](contract.Step{Input: "modified"}, map[string]any{"modified": got}, fetch, ctx)
	if err != nil {
		t.Fatal(err)
	}
	result, err := reg["php.info_page_detect"](contract.Step{Input: "response"}, map[string]any{"response": resp}, fetch, ctx)
	if err != nil || result != true {
		t.Fatalf("PHP info signature: %v %v", result, err)
	}
	result, err = reg["php.info_page_detect"](contract.Step{Input: "page"}, values, fetch, ctx)
	if err != nil || result != false {
		t.Fatalf("PHP info false positive: %v %v", result, err)
	}
}
