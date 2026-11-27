package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLoopbackOnly(t *testing.T) {
	for _, v := range []string{"https://127.0.0.1:18099", "http://localhost:18099", "http://192.168.1.1:80", "http://127.0.0.1:18099/other", "http://127.0.0.1:18099?x=y", "http://user@127.0.0.1:18099"} {
		if _, e := localURL(v); e == nil {
			t.Errorf("allowed %s", v)
		}
	}
	if _, e := localURL("http://127.0.0.1:18099"); e != nil {
		t.Fatal(e)
	}
}
func TestFixtureEvidence(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/runtime.php":
			fmt.Fprint(w, `{"fixture_id":"vulnora-r2-fpm-v09941","sapi":"fpm-fcgi","file_uploads":false,"progress_enabled":false,"progress_cleanup":true}`)
		case "/multipart.php":
			fmt.Fprint(w, `{"fixture_id":"vulnora-r2-fpm-v09941","received":false}`)
		case "/worker.php":
			fmt.Fprint(w, `{"fixture_id":"vulnora-r2-fpm-v09941","worker_pid":15}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	res, n, e := assess(context.Background(), srv.URL, "restricted", false)
	if e != nil {
		t.Fatal(e)
	}
	if n != 6 || len(res.Checks) != 6 || res.WorkersObserved != 1 {
		t.Fatalf("unexpected %+v requests=%d", res, n)
	}
	for _, x := range res.Checks {
		if x.Status != "passed" {
			t.Errorf("check failed: %+v", x)
		}
	}
}
func TestWrongIdentity(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `{"fixture_id":"wrong"}`) }))
	defer srv.Close()
	_, _, e := assess(context.Background(), srv.URL, "restricted", false)
	if e == nil || !strings.Contains(e.Error(), "identity") {
		t.Fatalf("expected identity error, got %v", e)
	}
}
