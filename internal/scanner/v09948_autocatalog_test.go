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

// Proves the automatic-first contract with no WorkflowIDs: introducing a
// supported definition in a category folder changes the next scan, without
// a Go operator or core registry edit. All HTTP is isolated in httptest.
func TestV09948AutomaticCatalogAdditionWithoutWorkflowSelection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/lab/marker.php" {
			_, _ = w.Write([]byte("UNIQUE_CONTROLLED_MARKER_482"))
			return
		}
		_, _ = w.Write([]byte("<html>lab landing</html>"))
	}))
	defer srv.Close()

	dir := t.TempDir()
	cfg := Config{Target: srv.URL + "/lab/", Scope: "path", RulesDir: t.TempDir(), WorkflowsDir: dir, MaxPages: 1, MaxRequests: 12, DisableAutoProbes: true}
	first, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if first.Stats.WorkflowsExecuted != 0 {
		t.Fatalf("unexpected workflows: %+v", first.Stats)
	}

	nested := filepath.Join(dir, "php", "disclosure")
	if err := os.MkdirAll(nested, 0700); err != nil {
		t.Fatal(err)
	}
	definition := `{"id":"v09948-auto-added","name":"Controlled marker evidence","steps":[{"use":"http.get","path":"./marker.php","save_as":"r"},{"use":"response.body_contains","input":"r","value":"UNIQUE_CONTROLLED_MARKER_482","save_as":"matched"}],"result":{"confirmed_when":"matched","status":"potential"}}`
	if err := os.WriteFile(filepath.Join(nested, "check.json"), []byte(definition), 0600); err != nil {
		t.Fatal(err)
	}
	second, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if second.Stats.WorkflowsExecuted != 1 {
		t.Fatalf("new workflow not executed automatically: %+v", second.Stats)
	}
	found := false
	for _, f := range second.Findings {
		if f.RuleID == "v09948-auto-added" {
			found = true
		}
	}
	if !found {
		t.Fatalf("automatically added definition not reported: %+v", second.Findings)
	}
}

func TestV09948AutomaticCatalogInvalidDefinitionFailsClosed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) }))
	defer srv.Close()
	dir := t.TempDir()
	nested := filepath.Join(dir, "php")
	if err := os.MkdirAll(nested, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nested, "invalid.json"), []byte(`{"id":"bad","steps":[{"use":"unknown.operator"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	_, err := Run(context.Background(), Config{Target: srv.URL, RulesDir: t.TempDir(), WorkflowsDir: dir, MaxPages: 1, MaxRequests: 10})
	if err == nil || !strings.Contains(err.Error(), "invalid.json") {
		t.Fatalf("invalid installed workflow not rejected: %v", err)
	}
}
