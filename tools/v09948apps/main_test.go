package main

import (
	"context"
	"strings"
	"testing"
)

func TestBaseRestriction(t *testing.T) {
	for _, u := range []string{"https://127.0.0.1:18102", "http://localhost:18102", "http://127.0.0.1:18099", "http://127.0.0.1:18102/extra", "http://127.0.0.1:18102?x=y", "http://example.com:18102"} {
		if _, err := baseURL(u); err == nil {
			t.Fatalf("accepted %s", u)
		}
	}
}
func TestAuthorizationRequired(t *testing.T) {
	_, err := run(context.Background(), "http://127.0.0.1:18102", false)
	if err == nil || !strings.Contains(err.Error(), "authorize-lab") {
		t.Fatalf("expected authorization rejection: %v", err)
	}
}
func TestTokenRegex(t *testing.T) {
	m := tokenRE.FindStringSubmatch(`<input name="csrf_token" value="0123456789abcdef0123456789abcdef">`)
	if len(m) != 2 {
		t.Fatal("token not parsed")
	}
}
