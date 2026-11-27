package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestOriginScope(t *testing.T) {
	if _, e := origin("http://192.168.28.130", "192.168.28.130"); e != nil {
		t.Fatal(e)
	}
	for _, s := range []string{"http://example.com", "http://192.168.28.131", "http://192.168.28.130/dvwa/", "http://192.168.28.130:9090", "http://127.0.0.1:18103"} {
		if _, e := origin(s, "192.168.28.130"); e == nil {
			t.Fatalf("accepted %s", s)
		}
	}
}
func TestRedirectScope(t *testing.T) {
	base := "http://192.168.28.130"
	if _, e := redirectPath("/mutillidae/index.php?page=login.php", base); e != nil {
		t.Fatal(e)
	}
	for _, s := range []string{"http://evil.invalid/", "/dvwa/login.php", "/mutillidae/../admin", "/mutillidae/index.php?page=../../secret", "/mutillidae/%2fsecret"} {
		if _, e := redirectPath(s, base); e == nil {
			t.Errorf("accepted %s", s)
		}
	}
}
func TestRunBoundedNoPost(t *testing.T) {
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.Method != "GET" {
			t.Errorf("unexpected %s", r.Method)
		}
		if strings.Contains(r.URL.RawQuery, "upload-file.php") {
			w.Header().Set("Location", "/mutillidae/index.php?page=login.php")
			w.WriteHeader(302)
			return
		}
		w.Write([]byte("Mutillidae PHP Version phpinfo() Loaded Configuration File"))
	}))
	defer srv.Close()
	rep := run(context.Background(), srv.URL, 3*time.Second, []byte(`{"checks":[{"area":"R5","name":"cmd","status":"passed_scoped","detail":"not_demonstrated"}]}`))
	if requests != 7 || rep.Requests != 7 {
		t.Fatalf("requests %d report %d", requests, rep.Requests)
	}
	if rep.Decision != "review_required" {
		t.Fatal(rep.Decision)
	}
	for _, x := range rep.Observations {
		if x.Name == "prior_cmd" && !strings.Contains(x.Detail, "not_demonstrated") {
			t.Fatal(x.Detail)
		}
	}
}
