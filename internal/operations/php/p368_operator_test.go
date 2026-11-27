package php

import (
	"context"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"net/http"
	"testing"
)

func TestP368PHPRegisteredOperatorsPositiveNegativeAndInput(t *testing.T) {
	reg := contract.Registry{}
	Register(reg)
	cases := []struct {
		name     string
		response contract.Response
		want     bool
	}{
		{"php.error_detect", contract.Response{Status: 200, Body: "Warning: controlled failure in /fixture/index.php on line 12"}, true},
		{"php.error_detect", contract.Response{Status: 200, Body: "No error"}, false},
		{"php.error_detect", contract.Response{Status: 500, Body: "Warning: controlled failure in /fixture/index.php on line 12"}, false},
		{"php.version_disclosed", contract.Response{Status: 200, Headers: http.Header{"X-Powered-By": []string{"PHP/8.5.12"}}}, true},
		{"php.version_disclosed", contract.Response{Status: 200, Headers: http.Header{"X-Powered-By": []string{"hidden"}}}, false},
		{"php.info_page_detect", contract.Response{Status: 200, Body: "PHP Version 8.5.12 phpinfo()"}, true},
		{"php.info_page_detect", contract.Response{Status: 200, Body: "PHP Version 8.5.12"}, false},
	}
	for i, tc := range cases {
		t.Run(tc.name+"/case-"+string(rune('a'+i)), func(t *testing.T) {
			got, err := reg[tc.name](contract.Step{Input: "response"}, map[string]any{"response": tc.response}, nil, context.Background())
			if err != nil || got != tc.want {
				t.Fatalf("got %v err %v want %v", got, err, tc.want)
			}
		})
	}
	for name, op := range reg {
		_, err := op(contract.Step{Input: "missing"}, nil, nil, context.Background())
		if err == nil {
			t.Errorf("%s accepted missing response", name)
		}
	}
}
