package response

import (
	"context"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"net/http"
	"testing"
)

func TestSessionResponsePredicates(t *testing.T) {
	r := contract.Response{Status: 302, Headers: http.Header{"Location": []string{"/login.php"}, "Set-Cookie": []string{"SID=abc; Secure; HttpOnly; SameSite=Lax"}}}
	v := map[string]any{"r": r}
	cases := []struct {
		name  string
		fn    contract.Operation
		value string
		want  bool
	}{
		{"redirect", AuthChallenge, "", true}, {"secure", CookieSecure, "SID", true}, {"http_only", CookieHTTPOnly, "SID", true}, {"absent", CookieSecure, "missing", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.fn(contract.Step{Input: "r", Value: tc.value}, v, nil, context.Background())
			if err != nil || got != tc.want {
				t.Fatalf("got %v err %v", got, err)
			}
		})
	}
	r.Headers.Set("Set-Cookie", "SID=abc")
	for _, fn := range []contract.Operation{CookieSecure, CookieHTTPOnly} {
		got, _ := fn(contract.Step{Input: "r", Value: "SID"}, v, nil, context.Background())
		if got != false {
			t.Fatalf("missing cookie flag should be false: %v", got)
		}
	}
}
