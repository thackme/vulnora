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

func TestP310ApprovedPOSTOnCrawledPage(t *testing.T) {
	posts := 0

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/p310/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<a href="/p310/lookup.php">Lookup</a>`))

		case "/p310/lookup.php":
			if r.Method == http.MethodGet {
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte(
					`<form action="/p310/lookup.php" method="POST">` +
						`<input name="id" value="1">` +
						`<input type="submit" name="Submit" value="Submit">` +
						`</form>`,
				))
				return
			}

			posts++
			_ = r.ParseForm()
			value := r.Form.Get("id")

			w.Header().Set("Content-Type", "text/plain")

			if strings.Contains(value, "' AND '1'='2") {
				_, _ = w.Write([]byte("P310_EMPTY"))
			} else {
				_, _ = w.Write([]byte("P310_ROW_FOUND"))
			}

		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	config := struct {
		Forms []map[string]any `json:"forms"`
	}{
		Forms: []map[string]any{
			{
				"action":            server.URL + "/p310/lookup.php",
				"method":            "POST",
				"post_read_only":    true,
				"test_parameter":    "id",
				"baseline_value":    "1",
				"baseline_contains": "P310_ROW_FOUND",
				"sql_control_style": "string",
				"fields": map[string]any{
					"id":     map[string]string{"literal": "1"},
					"Submit": map[string]string{"literal": "Submit"},
				},
			},
		},
	}

	data, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}

	configPath := filepath.Join(t.TempDir(), "sql-forms.json")
	if err := os.WriteFile(configPath, data, 0600); err != nil {
		t.Fatal(err)
	}

	report, err := Run(context.Background(), Config{
		Target:            server.URL + "/p310/",
		Scope:             "path",
		MaxPages:          5,
		MaxRequests:       30,
		Active:            true,
		AuthorizeLab:      true,
		DisableAutoProbes: true,
		SQLFormValuesFile: configPath,
		WorkflowsDir:      filepath.Join("..", "..", "workflows"),
		RulesDir:          t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}

	if posts != 8 {
		t.Fatalf("expected six approved POST controls, got %d", posts)
	}

	if report.Stats.SQLControlPosts != 6 {
		t.Fatalf("SQL POST counter incorrect: %+v", report.Stats)
	}

	found := false
	for _, assessment := range report.ParameterAssessments {
		if assessment.Workflow == "generic-sql-post" &&
			assessment.Outcome == "observed" {
			found = true
		}
	}

	if !found {
		t.Fatalf("approved child-page POST not assessed: %+v", report.ParameterAssessments)
	}

	if report.Stats.ActiveRequests > 20 {
		t.Fatalf("active budget exceeded: %+v", report.Stats)
	}
}
