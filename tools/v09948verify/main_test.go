package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestURLBoundaries(t *testing.T) {
	for _, raw := range []string{"https://127.0.0.1:18099", "http://localhost:18099", "http://127.0.0.1:9999", "http://127.0.0.1:18101/path", "http://127.0.0.1:18101?x=1"} {
		if _, e := localURL(raw); e == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
}
func TestFailClosedR2(t *testing.T) {
	dir := t.TempDir()
	a := prior{SchemaVersion: 1, Decision: "review_required", HistoricalSourcesVerified: 42}
	for n := 1; n <= 9; n++ {
		a.Areas = append(a.Areas, area{ID: "R" + string(rune('0'+n)), Acceptance: "review_required"})
	}
	i := integrated{SchemaVersion: 1, Requirement: "R2", Decision: "review_required", Sources: []source{{Kind: "cli", Checks: 10, Requests: 4, SHA256: string(make([]byte, 64))}, {Kind: "fpm", Checks: 12, Requests: 12, SHA256: string(make([]byte, 64))}, {Kind: "cgi", Checks: 10, Requests: 9, SHA256: string(make([]byte, 64))}}}
	for idx := range i.Sources {
		filename := []string{"cli.json", "fpm.json", "cgi.json"}[idx]
		b := []byte(`{"ok":true}`)
		_ = os.WriteFile(filepath.Join(dir, filename), b, 0600)
		sum := sha256.Sum256(b)
		i.Sources[idx].Path = filename
		i.Sources[idx].SHA256 = hex.EncodeToString(sum[:])
	}
	for _, v := range []struct {
		filename string
		value    any
	}{{"a.json", a}, {"i.json", i}} {
		b, _ := json.Marshal(v.value)
		_ = os.WriteFile(filepath.Join(dir, v.filename), b, 0600)
	}
	r, e := run(context.Background(), filepath.Join(dir, "a.json"), filepath.Join(dir, "i.json"), dir, false)
	if e != nil || r.R2Checks != 32 || r.Areas[1].LaterR2Evidence == "" {
		t.Fatalf("reconcile failure: %v", e)
	}
	i.Sources[2].Checks = 9
	b, _ := json.Marshal(i)
	_ = os.WriteFile(filepath.Join(dir, "i.json"), b, 0600)
	if _, e = run(context.Background(), filepath.Join(dir, "a.json"), filepath.Join(dir, "i.json"), dir, false); e == nil {
		t.Fatal("accepted missing check")
	}
}
func TestProbeRejectsWrongIdentity(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"fixture_id": "wrong", "sapi": "fpm-fcgi", "file_uploads": false})
	}))
	defer s.Close()
	if _, e := fixtureProbe(context.Background(), "bad", s.URL, "fpm-fcgi", "expected", false); e == nil {
		t.Fatal("accepted wrong fixture")
	}
}
