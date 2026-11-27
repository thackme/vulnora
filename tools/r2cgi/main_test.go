package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLocalBaseRejectsRemoteAndMalformed(t *testing.T) {
	for _, v := range []string{"https://127.0.0.1:18101", "http://localhost:18101", "http://8.8.8.8:18101", "http://127.0.0.1:18101/other", "http://127.0.0.1:18101/?test=1", "http://a@127.0.0.1:18101"} {
		if _, e := localBase(v); e == nil {
			t.Errorf("accepted %q", v)
		}
	}
	if _, e := localBase("http://127.0.0.1:18101"); e != nil {
		t.Fatal(e)
	}
}
func TestFixtureChecksAndWrongSAPI(t *testing.T) {
	t.Run("wrong-sapi", func(t *testing.T) {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			json.NewEncoder(w).Encode(runtimeResponse{FixtureID: fixtureID, SAPI: "fpm-fcgi"})
		}))
		defer s.Close()
		_, e := assess(context.Background(), s.URL, nil)
		if e == nil || !strings.Contains(e.Error(), "expected cgi-fcgi") {
			t.Fatalf("unexpected error %v", e)
		}
	})
	t.Run("valid", func(t *testing.T) {
		sessions := map[string]int{}
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/runtime.php":
				json.NewEncoder(w).Encode(runtimeResponse{fixtureID, "cgi-fcgi", "8.2.0", "0", "1"})
			case "/query.php":
				v := r.URL.Query().Get("token")
				json.NewEncoder(w).Encode(queryResponse{fixtureID, "cgi-fcgi", true, &v})
			case "/state.php":
				json.NewEncoder(w).Encode(stateResponse{fixtureID, "cgi-fcgi", 1, 2})
			case "/session.php":
				key := ""
				if c, e := r.Cookie("sid"); e == nil {
					key = c.Value
				}
				if key == "" {
					key = string(rune('a' + len(sessions)))
					http.SetCookie(w, &http.Cookie{Name: "sid", Value: key, Path: "/"})
				}
				sessions[key]++
				json.NewEncoder(w).Encode(sessionResponse{fixtureID, "cgi-fcgi", sessions[key]})
			default:
				http.NotFound(w, r)
			}
		}))
		defer s.Close()
		r, e := assess(context.Background(), s.URL, nil)
		if e != nil {
			t.Fatal(e)
		}
		if r.Decision != "passed_scoped" || r.Requests != 9 || len(r.Checks) != 10 {
			t.Fatalf("unexpected report %+v", r)
		}
	})
}
func TestHashesRequireAllSources(t *testing.T) {
	root := t.TempDir()
	if _, e := hashes(root); e == nil {
		t.Fatal("expected missing source error")
	}
	os.WriteFile(filepath.Join(root, "compose.yaml"), []byte("test"), 0600)
}
