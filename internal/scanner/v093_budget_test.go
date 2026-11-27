package scanner

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestV093BudgetCannotBeExceeded(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++; fmt.Fprint(w, "okay") }))
	defer srv.Close()
	cfg := Config{Target: srv.URL + "/index.php?id=1", Scope: "path", MaxPages: 1, MaxRequests: 3, Active: true, DisableAutoProbes: true, RulesDir: t.TempDir(), WorkflowsDir: filepath.Join("..", "..", "workflows"), WorkflowIDs: []string{"generic-sql-get"}}
	rep, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Status != "partial" || rep.Stats.RequestsTotal != 3 || hits != 3 || len(rep.Observations) != 0 {
		t.Fatalf("budget control failed: status=%v stats=%+v hits=%d", rep.Status, rep.Stats, hits)
	}
}
