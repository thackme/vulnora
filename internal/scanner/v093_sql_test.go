package scanner

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestV093GenericSQLGETDifferential(t *testing.T) {
	for _, tc := range []struct {
		name       string
		vulnerable bool
		want       int
	}{
		{"true-boolean-difference", true, 1},
		{"secure-same-result", false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requests := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests++
				w.Header().Set("Content-Type", "text/html")
				q := r.URL.Query().Get("id")
				if q == "1' AND '1'='2" && tc.vulnerable {
					fmt.Fprint(w, "<div>NO RECORDS</div>")
					return
				}
				fmt.Fprint(w, "<div>ONE RECORD</div>")
			}))
			defer srv.Close()
			cfg := Config{Target: srv.URL + "/index.php?id=1", Scope: "path", MaxPages: 1, MaxRequests: 8, Active: true, DisableAutoProbes: true, RulesDir: t.TempDir(), WorkflowsDir: filepath.Join("..", "..", "workflows"), WorkflowIDs: []string{"generic-sql-get"}}
			rep, err := Run(context.Background(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			if rep.Status != "completed" || rep.Stats.RequestsTotal != 7 || requests != 7 || rep.Stats.ActiveRequests != 5 || rep.Stats.SQLControlGets != 5 {
				t.Fatalf("unexpected scan: %+v errors=%v", rep.Stats, rep.Errors)
			}
			if len(rep.Observations) != tc.want {
				t.Fatalf("observations=%+v wanted=%d", rep.Observations, tc.want)
			}
			if len(rep.Findings) != 0 {
				t.Fatal("generic SQL must not confirm exploitation")
			}
		})
	}
}

func TestV093GenericSQLReflectedInputsNotConfirmed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprintf(w, "<p>%s</p>", r.URL.Query().Get("name")) }))
	defer srv.Close()
	cfg := Config{Target: srv.URL + "/lookup.php?name=1", Scope: "path", MaxPages: 1, MaxRequests: 8, Active: true, DisableAutoProbes: true, RulesDir: t.TempDir(), WorkflowsDir: filepath.Join("..", "..", "workflows"), WorkflowIDs: []string{"generic-sql-get"}}
	rep, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Observations) != 0 || len(rep.Findings) != 0 {
		t.Fatalf("reflected payload caused false positive %+v", rep.Observations)
	}
}
func TestV093GenericSQLRequiresActive(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "ok") }))
	defer srv.Close()
	cfg := Config{Target: srv.URL + "/lookup.php?id=1", Scope: "path", MaxPages: 1, MaxRequests: 8, Active: false, DisableAutoProbes: true, RulesDir: t.TempDir(), WorkflowsDir: filepath.Join("..", "..", "workflows"), WorkflowIDs: []string{"generic-sql-get"}}
	rep, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Stats.ActiveRequests != 0 || len(rep.Observations) != 0 || rep.Stats.RequestsTotal != 1 {
		t.Fatalf("unsafe inactive scan %+v", rep.Stats)
	}
	if len(rep.SkippedWorkflows) == 0 || !strings.Contains(rep.SkippedWorkflows[0].Reason, "-active") {
		t.Fatalf("missing explicit skip %+v", rep.SkippedWorkflows)
	}
}
