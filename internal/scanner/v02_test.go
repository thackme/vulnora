package scanner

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

func TestV02DiscoveryAccounting(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "info.json"), []byte(`{"id":"phpinfo","name":"PHPInfo","severity":"medium","path":"/phpinfo.php","contains":"PHP Version"}`), 0600)
	hits := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			w.Header().Set("X-Powered-By", "PHP/8.2")
			w.Write([]byte(`<a href="/">home</a><a href="/p.php?id=1&amp;x=2">one</a><a href="/p.php?id=1&amp;x=2">dup</a><form method="post" action="/login.php"><input name="user"><input name="pass"></form>`))
		case "/phpinfo.php":
			w.Write([]byte("PHP Version 8.2"))
		default:
			w.Header().Set("Content-Type", "text/html")
			w.Write([]byte("ok"))
		}
	}))
	defer server.Close()
	rep, err := Run(context.Background(), Config{Target: server.URL, RulesDir: dir, MaxPages: 1})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Stats.PagesCrawled != 1 || len(rep.Checked) != 1 {
		t.Fatalf("crawl max exceeded: %+v", rep.Stats)
	}
	if rep.Stats.RequestsTotal != 2 || rep.Stats.RuleRequests != 1 || hits != 2 {
		t.Fatalf("incorrect requests: %+v hits=%d", rep.Stats, hits)
	}
	if len(rep.Findings) != 1 || len(rep.RuleChecked) != 1 {
		t.Fatalf("rule check failure: %+v", rep)
	}
	if len(rep.Forms) != 1 || rep.Forms[0].Method != "POST" || len(rep.Forms[0].Fields) != 2 {
		t.Fatalf("form discovery: %+v", rep.Forms)
	}
	if len(rep.Technologies) == 0 || rep.Technologies[0].Name != "PHP" {
		t.Fatalf("fingerprint: %+v", rep.Technologies)
	}
	if len(rep.Endpoints) != 2 {
		t.Fatalf("expected base and parameterized endpoint, got %+v", rep.Endpoints)
	}
	raw, _ := json.Marshal(rep)
	if !strings.Contains(string(raw), `"rule_checked_urls"`) {
		t.Fatal("report missing distinct rule URLs")
	}
}
func TestV02FailedScanStatus(t *testing.T) {
	dir := t.TempDir()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	addr := srv.URL
	srv.Close()
	rep, err := Run(context.Background(), Config{Target: addr, RulesDir: dir, MaxPages: 2})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Status != "failed" || rep.Stats.PagesCrawled != 0 || len(rep.Errors) == 0 {
		t.Fatalf("expected failed report: %+v", rep)
	}
}
func TestV02DuplicateHomeAndParameters(t *testing.T) {
	dir := t.TempDir()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<a href="/">home</a><a href="/?a=1">params</a>`))
	}))
	defer srv.Close()
	rep, err := Run(context.Background(), Config{Target: srv.URL, RulesDir: dir, MaxPages: 2})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Checked) != 2 || rep.Checked[0] == rep.Checked[1] {
		t.Fatalf("unexpected URLs: %v", rep.Checked)
	}
}
