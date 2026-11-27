package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadRulesAndRun(t *testing.T) {
	dir := t.TempDir()
	r := `{"id":"exposure","name":"Test exposure","severity":"info","path":"/phpinfo.php","contains":"PHP Version"}`
	if err := os.WriteFile(filepath.Join(dir, "rule.json"), []byte(r), 0600); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/phpinfo.php" {
			w.Write([]byte("PHP Version 8.x"))
		} else {
			w.Header().Set("Content-Type", "text/html")
			w.Write([]byte(`<a href="/about.php">About</a>`))
		}
	}))
	defer server.Close()
	rep, err := Run(context.Background(), Config{Target: server.URL, RulesDir: dir, MaxPages: 5})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Findings) != 1 {
		t.Fatalf("expected one potential finding, got %d", len(rep.Findings))
	}
	if !strings.Contains(strings.Join(rep.Checked, ","), "about.php") {
		t.Fatal("crawler missed linked page")
	}
}
func TestRejectCrossOriginRulePath(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "rule.json"), []byte(`{"id":"x","name":"x","path":"//bad.example/","contains":"x"}`), 0600)
	if _, err := LoadRules(dir); err == nil {
		t.Fatal("expected rejection")
	}
}
