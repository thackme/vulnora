package authops

import (
	"context"
	"errors"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestSessionFlowAndNoSecretInReceipt(t *testing.T) {
	t.Setenv("VULNORA_USERNAME", "lab-user")
	t.Setenv("VULNORA_PASSWORD", "lab-pass")
	sent := []string{}
	session := false
	fetch := func(_ context.Context, r contract.Request) (contract.Response, error) {
		sent = append(sent, r.Method+" "+r.URL)
		switch {
		case r.Method == "GET" && strings.HasSuffix(r.URL, "login.php"):
			return contract.Response{URL: "http://127.0.0.1:8080/auth-session/login.php", Status: 200, Headers: http.Header{"Content-Type": []string{"text/html"}}, Body: `<form method="post" action="login.php"><input type="text" name="username"><input type="password" name="password"><input type="submit" name="Login" value="Login"></form>`}, nil
		case r.Method == "POST" && strings.HasSuffix(r.URL, "login.php"):
			if r.AuthContext != "workflow_session" || r.Purpose != "approved_form_login" {
				t.Fatal("missing approval purpose")
			}
			v, _ := url.ParseQuery(r.Body)
			if v.Get("username") != "lab-user" || v.Get("password") != "lab-pass" {
				t.Fatal("incorrect form")
			}
			session = true
			return contract.Response{URL: "http://127.0.0.1:8080/auth-session/protected.php", Status: 200}, nil
		case r.Method == "GET" && strings.HasSuffix(r.URL, "protected.php"):
			if !session {
				return contract.Response{URL: "http://127.0.0.1:8080/auth-session/login.php", Status: 200}, nil
			}
			return contract.Response{URL: "http://127.0.0.1:8080/auth-session/protected.php", Status: 200, Headers: http.Header{"Content-Type": []string{"text/html"}}, Body: "private VULNORA_AUTHENTICATED_LAB_MARKER"}, nil
		}
		return contract.Response{}, errors.New("unexpected request")
	}
	ctx := contract.WithRequestFetch(context.Background(), fetch)
	receipt, err := FormLogin(contract.Step{Path: "./auth-session/login.php"}, nil, nil, ctx)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(strings.TrimSpace(receipt.(LoginReceipt).Endpoint)), "lab-pass") {
		t.Fatal("secret leaked")
	}
	verified, err := VerifySession(contract.Step{Input: "login", Path: "./auth-session/protected.php", Value: "VULNORA_AUTHENTICATED_LAB_MARKER"}, map[string]any{"login": receipt}, nil, ctx)
	if err != nil || verified != true {
		t.Fatalf("session check failed: %v %v", verified, err)
	}
	if len(sent) != 3 {
		t.Fatalf("request count %d", len(sent))
	}
}
func TestMissingCredentialsRejectedBeforeNetwork(t *testing.T) {
	t.Setenv("VULNORA_USERNAME", "")
	t.Setenv("VULNORA_PASSWORD", "")
	_, err := FormLogin(contract.Step{Path: "./auth-session/login.php"}, nil, nil, context.Background())
	if err == nil {
		t.Fatal("missing credentials accepted")
	}
}
func TestAmbiguousLoginRejected(t *testing.T) {
	t.Setenv("VULNORA_USERNAME", "u")
	t.Setenv("VULNORA_PASSWORD", "p")
	called := 0
	ctx := contract.WithRequestFetch(context.Background(), func(_ context.Context, r contract.Request) (contract.Response, error) {
		called++
		if r.Method == "POST" {
			t.Fatal("ambiguous login submitted")
		}
		body := strings.Repeat(`<form method="post" action="login.php"><input name="username" type="text"><input name="password" type="password"></form>`, 2)
		return contract.Response{URL: "http://127.0.0.1:8080/auth-session/login.php", Status: 200, Headers: http.Header{"Content-Type": []string{"text/html"}}, Body: body}, nil
	})
	_, err := FormLogin(contract.Step{Path: "./auth-session/login.php"}, nil, nil, ctx)
	if err == nil || called != 1 {
		t.Fatalf("expected ambiguous rejection, calls=%d err=%v", called, err)
	}
}
