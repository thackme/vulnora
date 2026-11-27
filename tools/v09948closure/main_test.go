package main

import (
	"context"
	"testing"
)

func TestLocalURLRejectsExternal(t *testing.T) {
	for _, u := range []string{"https://127.0.0.1:8080", "http://example.org:8080", "http://localhost:8080", "http://127.0.0.1:8080/other", "http://127.0.0.1:8080?x=1", "http://foo@127.0.0.1:8080"} {
		if _, e := localBase(u); e == nil {
			t.Fatalf("accepted: %s", u)
		}
	}
}
func TestPathRejectsUnsafe(t *testing.T) {
	for _, p := range []string{"http://example.org", "//example.org", "/../../etc/passwd", "/%2e%2e/config", "/bad\\path", "relative"} {
		if e := safePath(p); e == nil {
			t.Fatalf("accepted: %s", p)
		}
	}
}
func TestRequiresAuthorization(t *testing.T) {
	_, e := runProbe(context.Background(), probeSpec{Base: "http://127.0.0.1:8080", ID: "example"}, false)
	if e == nil {
		t.Fatal("authorization missing")
	}
}
func TestReconcileDoesNotAutoAccept(t *testing.T) {
	a := audit{}
	a.Areas = append(a.Areas, struct {
		ID         string `json:"id"`
		Name       string `json:"name"`
		Confirmed  int    `json:"confirmed"`
		Negative   int    `json:"negative_controls"`
		Historical string `json:"historical_status"`
	}{ID: "R1", Confirmed: 1, Negative: 1})
	r := reconcile(a, apps{Checks: []check{{ID: "positive", Area: "R1", Status: "passed"}}}, ext{R2Checks: 32})
	if r.Decision != "review_required" || len(r.Areas) != 1 || r.Areas[0].Acceptance != "review_required" {
		t.Fatal("automatic acceptance forbidden")
	}
}
