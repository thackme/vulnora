package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestP256GETSubmitContext(t *testing.T) {
	for _, tc := range []struct {
		name       string
		vulnerable bool
		want       int
	}{
		{"vulnerable", true, 1},
		{"secure", false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			submitted := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/html")
				fmt.Fprint(w, `<form method="GET" action="/search.php"><input name="id" type="text"><input type="submit" name="Submit" value="GoRead"></form>`)

				if r.URL.Query().Get("Submit") != "GoRead" {
					fmt.Fprint(w, "<div>FORM NOT SUBMITTED</div>")
					return
				}
				submitted++

				if tc.vulnerable && r.URL.Query().Get("id") == "1' AND '1'='2" {
					fmt.Fprint(w, "<div>NO RECORDS</div>")
				} else {
					fmt.Fprint(w, "<div>ONE RECORD</div>")
				}
			}))
			defer srv.Close()

			cfg := Config{
				Target:            srv.URL + "/search.php?id=1",
				Scope:             "path",
				MaxPages:          1,
				MaxRequests:       8,
				Active:            true,
				DisableAutoProbes: true,
				RulesDir:          t.TempDir(),
				WorkflowsDir:      filepath.Join("..", "..", "workflows"),
				WorkflowIDs:       []string{"generic-sql-get"},
			}

			report, err := Run(context.Background(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			if submitted != 6 {
				t.Fatalf("expected six contextual SQL requests, got %d", submitted)
			}
			if len(report.Observations) != tc.want {
				t.Fatalf("observations=%d want=%d assessments=%+v",
					len(report.Observations), tc.want, report.ParameterAssessments)
			}
			if len(report.Findings) != 0 {
				t.Fatal("SQL differential must not be reported as confirmed exploitation")
			}
		})
	}
}

func TestP256SubmitValuesRemainPrivate(t *testing.T) {
	body := `<form method="GET" action="/search.php">
        <input name="id" value="PRIVATE_INPUT">
        <input type="hidden" name="token" value="PRIVATE_TOKEN">
        <input type="submit" name="Submit" value="GoRead">
    </form>`

	forms := extractForms("http://127.0.0.1/search.php", body)
	if len(forms) != 1 || forms[0].safeSubmitValue != "GoRead" {
		t.Fatalf("safe submit context missing")
	}
	data, err := json.Marshal(forms)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"PRIVATE_INPUT", "PRIVATE_TOKEN", "GoRead"} {
		if strings.Contains(string(data), value) {
			t.Fatalf("private value exported: %s", value)
		}
	}

	unsafe := extractForms("http://127.0.0.1/",
		`<form method="GET"><input name="id"><input type="submit" name="delete" value="Delete"></form>`)
	if len(unsafe) != 1 || unsafe[0].safeSubmitName != "" {
		t.Fatal("unsafe submit control retained")
	}
}
