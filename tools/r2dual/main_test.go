package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEndpointRestriction(t *testing.T) {
	for _, s := range []string{"http://localhost:18099", "https://127.0.0.1:18099", "http://127.0.0.1:18099/x", "http://127.0.0.1:18099/?x=1", "http://127.0.0.1:18100"} {
		if _, e := baseURL(s, "18099"); e == nil {
			t.Errorf("accepted %s", s)
		}
	}
}
func TestBoundedTwoTracks(t *testing.T) {
	f := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/multipart.php" {
			var m multipartResp
			m.Fixture = "vulnora-r2-fpm-v09941"
			if err := r.ParseMultipartForm(4096); err == nil && r.MultipartForm != nil {
				files := r.MultipartForm.File["probe"]
				m.Received = len(files) == 1 && files[0].Filename == "marker.txt"
			}
			json.NewEncoder(w).Encode(m)
			return
		}
		json.NewEncoder(w).Encode(fpmResp{Fixture: "vulnora-r2-fpm-v09946", SAPI: "fpm-fcgi", PID: 11, First: 1, Second: 2, Memory: 2097152, Peak: 2097152})
	}))
	defer f.Close()
	g := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("label")
		json.NewEncoder(w).Encode(cgiResp{Fixture: "vulnora-r2-cgi-v09946", SAPI: "cgi-fcgi", Accepted: true, Label: &v, Count: 1})
	}))
	defer g.Close()
	res, e := evaluate(context.Background(), client(), f.URL, f.URL, g.URL, nil)
	if e != nil {
		t.Fatal(e)
	}
	if res.Decision != "review_required" || res.Requests != 12 || len(res.TrackA) != 8 || len(res.TrackB) != 2 || len(res.TrackC) != 2 {
		t.Fatalf("unexpected result %+v", res)
	}
}
func TestWrongSAPIRejected(t *testing.T) {
	f := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(fpmResp{Fixture: "vulnora-r2-fpm-v09946", SAPI: "cli", PID: 1})
	}))
	defer f.Close()
	_, e := evaluate(context.Background(), client(), f.URL, f.URL, f.URL, nil)
	if e == nil || !strings.Contains(e.Error(), "SAPI") {
		t.Fatalf("expected fail closed SAPI: %v", e)
	}
}
func TestResponseUnknownFieldRejected(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"fixture_id":"vulnora-r2-fpm-v09946","sapi":"fpm-fcgi","worker_pid":1,"unexpected":true}`))
	}))
	defer s.Close()
	_, e := evaluate(context.Background(), client(), s.URL, s.URL, s.URL, nil)
	if e == nil || !strings.Contains(e.Error(), "unknown field") {
		t.Fatalf("expected strict reject: %v", e)
	}
}
