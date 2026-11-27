package scanner

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/YOUR_USERNAME/php-assessment/internal/workflow"
)

func TestV09948R5ModifiedDefinitionFailsClosed(t *testing.T) {
	original, err := os.ReadFile(filepath.Join(
		"..", "..", "workflows", "php-controlled-command-secure.json",
	))
	if err != nil {
		t.Fatal(err)
	}

	var def workflow.Definition
	if err := json.Unmarshal(original, &def); err != nil {
		t.Fatal(err)
	}

	if def.ID != "php-controlled-command-secure" ||
		len(def.Steps) != 8 ||
		def.Steps[0].Use != "http.get" {
		t.Fatal("unexpected original R5 definition")
	}

	// Same workflow ID and verifier, but an unauthorized earlier path.
	def.Steps[0].Path = "./unexpected.php"

	modified, err := json.Marshal(def)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	if err := os.WriteFile(
		filepath.Join(dir, "modified.json"), modified, 0600,
	); err != nil {
		t.Fatal(err)
	}

	var unexpectedRequests atomic.Int32

	server := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/unexpected.php" {
				unexpectedRequests.Add(1)
			}

			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte(r.URL.Query().Get("input")))
		},
	))
	defer server.Close()

	report, runErr := Run(context.Background(), Config{
		Target:            server.URL + "/command-secure.php",
		Scope:             "host",
		Active:            true,
		AuthorizeLab:      true,
		DisableAutoProbes: true,
		MaxPages:          1,
		MaxRequests:       20,
		RulesDir:          t.TempDir(),
		WorkflowsDir:      dir,
	})

	// A configuration rejection is acceptable. If a report is returned,
	// it must not have executed the altered request.
	if unexpectedRequests.Load() != 0 {
		t.Fatal("modified R5 definition issued an unauthorized HTTP request")
	}

	if runErr != nil {
		return
	}

	for _, finding := range report.Findings {
		if finding.RuleID == def.ID {
			t.Fatal("modified R5 definition produced a vulnerability finding")
		}
	}
}
