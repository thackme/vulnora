package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestAllowed(t *testing.T) {
	o, _ := url.Parse("http://127.0.0.1:18080")
	for _, tc := range []struct {
		s    string
		want bool
	}{{"http://127.0.0.1:18080/x", true}, {"http://127.0.0.1:18081/x", false}, {"http://example.com/x", false}, {"file:///etc/passwd", false}} {
		u, _ := url.Parse(tc.s)
		if allowed(u, o, "127.0.0.1") != tc.want {
			t.Fatalf("%q", tc.s)
		}
	}
}
func TestAssessment(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/vulnora-r7-canary.txt":
			w.Write([]byte("R7-TEST-MARK"))
		case "/mutillidae/index.php":
			p := r.URL.Query().Get("page")
			if p == "../vulnora-r1-canary.txt" {
				w.Write([]byte("R1-TEST-MARK"))
			} else if p == "document-viewer.php" {
				w.Write([]byte(`<iframe src="../vulnora-r7-canary.txt"></iframe>`))
			} else {
				w.Write([]byte("baseline"))
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	rep := assess(u, u.Hostname(), "R1-TEST-MARK", "R7-TEST-MARK")
	if rep.CheckedRequests != 5 {
		t.Fatal(rep.CheckedRequests)
	}
	var r1, r7 string
	for _, c := range rep.Checks {
		if c.Name == "inclusion_verdict" {
			r1 = c.Status
		}
		if c.Name == "server_side_traversal_verdict" {
			r7 = c.Status
		}
	}
	if r1 != "confirmed_scoped" || r7 != "not_demonstrated" {
		t.Fatal(r1, r7)
	}
}
func TestNegativeDoesNotConfirm(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("same text")) }))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	rep := assess(u, u.Hostname(), "R1-TEST-MARK", "")
	for _, c := range rep.Checks {
		if c.Name == "inclusion_verdict" && c.Status != "not_demonstrated" {
			t.Fatal(c)
		}
	}
}
func TestNoMarkersExported(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("R1-SECRETMARK")) }))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	rep := assess(u, u.Hostname(), "R1-SECRETMARK", "")
	for _, c := range rep.Checks {
		if strings.Contains(c.Detail, "R1-SECRETMARK") {
			t.Fatal("marker leaked")
		}
	}
}
