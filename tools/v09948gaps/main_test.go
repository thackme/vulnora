package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestOriginRejectsOutOfScope(t *testing.T) {
	for _, s := range []string{"http://example.com", "http://192.168.28.131", "http://192.168.28.130:9999", "https://192.168.28.130", "http://192.168.28.130/dvwa/", "http://192.168.28.130?x=1"} {
		if _, e := validateOrigin(s, "192.168.28.130"); e == nil {
			t.Errorf("accepted %s", s)
		}
	}
}
func TestObservationsAreNotFindings(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/mutillidae/") {
			t.Errorf("wrong route %s", r.URL.Path)
		}
		w.Write([]byte("Mutillidae demo page"))
	}))
	defer srv.Close()
	c := &http.Client{Timeout: time.Second}
	for _, q := range routes {
		ch := observe(context.Background(), c, srv.URL, q)
		if ch.Status != "observed" || ch.SHA256 == "" {
			t.Errorf("bad %+v", ch)
		}
	}
}
func TestReconcileKeepsInconclusive(t *testing.T) {
	p := Prior{Security: "low"}
	p.Checks = append(p.Checks, struct {
		Area   string `json:"area"`
		Name   string `json:"name"`
		Status string `json:"status"`
		Detail string `json:"detail"`
	}{Area: "R5", Name: "dvwa_command_operator", Status: "passed_scoped", Detail: "not_demonstrated: no markers"})
	r := reconcile("http://127.0.0.1", []byte(`{"checks":[]}`), p, nil)
	found := false
	for _, c := range r.Checks {
		if c.Area == "R5" {
			found = strings.Contains(c.Detail, "not_demonstrated")
		}
	}
	if !found || r.Decision != "review_required" {
		t.Fatal("incorrect promotion of R5 evidence")
	}
}
