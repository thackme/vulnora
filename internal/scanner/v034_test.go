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

func TestV034ControlledSQLBooleanPositiveNegativeAndPassive(t *testing.T) {
	for _, vulnerable := range []bool{true, false} {
		t.Run(fmt.Sprint(vulnerable), func(t *testing.T) {
			count := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !strings.HasPrefix(r.URL.Path, "/sql-") {
					fmt.Fprint(w, "<html>vulnora lab</html>")
					return
				}
				count++
				item := r.URL.Query().Get("item")
				if item == "1" || (vulnerable && item == "1 AND 1=1") {
					fmt.Fprint(w, "VULNORA_SQL_ROW_LAB")
				} else {
					fmt.Fprint(w, "VULNORA_SQL_NO_ROW")
				}
			}))
			defer srv.Close()
			folder := "php-sql-boolean-secure"
			if vulnerable {
				folder = "php-sql-boolean"
			}
			cfg := Config{Target: srv.URL + "/", Scope: "path", RulesDir: t.TempDir(), WorkflowsDir: filepath.Join("..", "..", "examples", folder), Active: true, DisableAutoProbes: true, MaxPages: 2, RequireWorkflows: true}
			report, err := Run(context.Background(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			if report.Stats.Errors != 0 || report.Stats.WorkflowRequests != 5 || report.Stats.ActiveRequests != 4 || report.Stats.WorkflowsExecuted != 1 || count != 5 {
				t.Fatalf("unexpected report: %+v count=%d errors=%v", report.Stats, count, report.Errors)
			}
			confirmed := 0
			for _, f := range report.Findings {
				if f.VulnerabilityID == "php.sql_boolean_injection" && f.Status == "confirmed" {
					confirmed++
				}
			}
			if (vulnerable && confirmed != 1) || (!vulnerable && confirmed != 0) {
				t.Fatalf("confirmed=%d vulnerable=%v", confirmed, vulnerable)
			}
			cfg.Active = false
			count = 0
			passive, err := Run(context.Background(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			if count != 0 || passive.Stats.ActiveRequests != 0 || passive.Stats.WorkflowsSkipped != 1 {
				t.Fatalf("passive behavior %+v count %d", passive.Stats, count)
			}
		})
	}
}
