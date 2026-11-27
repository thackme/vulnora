package httpops

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
)

func TestFormRefreshSingleGETOnRecognizedRejection(t *testing.T) {
	calls := 0
	ctx := contract.WithRequestFetch(context.Background(), func(_ context.Context, r contract.Request) (contract.Response, error) {
		calls++
		if r.Method != "GET" || r.URL != "http://127.0.0.1:8080/app/" || r.AuthContext != "workflow_session" {
			return contract.Response{}, errors.New("unexpected refresh request")
		}
		return contract.Response{URL: r.URL, Method: "GET", Status: 200, AuthContext: r.AuthContext, Headers: http.Header{"Content-Type": []string{"text/html"}}, Body: `<form method="POST" action="./process.php"><input type="hidden" name="csrf_token" value="secret"></form>`}, nil
	})
	vals := map[string]any{"rejected": contract.Response{URL: "http://127.0.0.1:8080/app/process.php", Method: "POST", Status: 403, AuthContext: "workflow_session", Body: "CSRF token rejected"}}
	out, err := FormRefresh(contract.Step{Input: "rejected", Path: "./", Value: "CSRF token rejected", AuthContext: "workflow_session"}, vals, nil, ctx)
	if err != nil || calls != 1 || out.(contract.Response).Status != 200 {
		t.Fatalf("out=%v calls=%d err=%v", out, calls, err)
	}
}

func TestFormRefreshRejectsUnauthorizedOrAmbiguous(t *testing.T) {
	calls := 0
	ctx := contract.WithRequestFetch(context.Background(), func(_ context.Context, _ contract.Request) (contract.Response, error) {
		calls++
		return contract.Response{}, nil
	})
	cases := []struct {
		name                     string
		status                   int
		method, body, auth, path string
	}{
		{"normal 200", 200, "POST", "CSRF token rejected", "workflow_session", "./"},
		{"authentication denial", 403, "POST", "Access denied", "workflow_session", "./"},
		{"missing session", 403, "POST", "CSRF token rejected", "", "./"},
		{"wrong request method", 403, "GET", "CSRF token rejected", "workflow_session", "./"},
		{"external host", 403, "POST", "CSRF token rejected", "workflow_session", "http://elsewhere.test/"},
		{"query", 403, "POST", "CSRF token rejected", "workflow_session", "./?redirect=1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			vals := map[string]any{"rejected": contract.Response{URL: "http://127.0.0.1:8080/app/process.php", Method: tc.method, Status: tc.status, AuthContext: tc.auth, Body: tc.body}}
			_, err := FormRefresh(contract.Step{Input: "rejected", Path: tc.path, Value: "CSRF token rejected", AuthContext: "workflow_session"}, vals, nil, ctx)
			if err == nil {
				t.Fatal("unexpected accepted refresh")
			}
		})
	}
	if calls != 0 {
		t.Fatalf("unexpected network requests %d", calls)
	}
}

func TestFormRefreshRejectsCrossOriginResponse(t *testing.T) {
	ctx := contract.WithRequestFetch(context.Background(), func(_ context.Context, r contract.Request) (contract.Response, error) {
		return contract.Response{URL: "http://elsewhere.test/", Method: "GET", Status: 200, Headers: http.Header{"Content-Type": []string{"text/html"}}, Body: "<form></form>"}, nil
	})
	vals := map[string]any{"rejected": contract.Response{URL: "http://127.0.0.1:8080/app/process.php", Method: "POST", Status: 403, AuthContext: "workflow_session", Body: "CSRF token rejected"}}
	_, err := FormRefresh(contract.Step{Input: "rejected", Path: "./", Value: "CSRF token rejected", AuthContext: "workflow_session"}, vals, nil, ctx)
	if err == nil || !strings.Contains(err.Error(), "origin") {
		t.Fatalf("expected redirect rejection: %v", err)
	}
}
