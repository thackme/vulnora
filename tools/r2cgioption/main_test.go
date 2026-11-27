package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRejectsOutsideLoopback(t *testing.T) {
	for _, s := range []string{"https://127.0.0.1:18101", "http://localhost:18101", "http://8.8.8.8:80", "http://127.0.0.1:18101/other", "http://127.0.0.1:18101?q=x"} {
		if _, err := loopbackBase(s); err == nil {
			t.Fatalf("accepted %q", s)
		}
	}
}
func TestCGIOptionClassification(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.URL.RawQuery == "label=R2SAFE" {
			fmt.Fprint(w, `{"fixture_id":"vulnora-r2-cgi-v09946","sapi":"cgi-fcgi","label_accepted":true,"label":"R2SAFE"}`)
			return
		}
		if r.URL.RawQuery == "-v" {
			fmt.Fprint(w, "PHP 8.2.36 (cgi-fcgi) test\n")
			return
		}
		http.Error(w, "bad query", 400)
	}))
	defer server.Close()
	base, err := loopbackBase(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	r, err := execute(context.Background(), base)
	if err != nil {
		t.Fatal(err)
	}
	if requests != 2 || r.Requests != 2 || r.Decision != "review_required" || r.Observations[1].Classification != "informational_cgi_option_output_observed" {
		t.Fatalf("unexpected result: %+v", r)
	}
}
func TestFixtureIdentityFailClosed(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "not the fixture") }))
	defer server.Close()
	r, err := execute(context.Background(), server.URL)
	if err == nil || r.Requests != 2 || !strings.Contains(err.Error(), "fixture") {
		t.Fatalf("missing fail-closed: %v %+v", err, r)
	}
}
