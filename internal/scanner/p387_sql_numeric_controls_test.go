package scanner

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

// P387: the installed automatic workflow must adapt to the numeric-only PHP
// fixture rather than turning input validation (422) into a partial scan.
func TestP387AutomaticNumericSQLControls(t *testing.T) {
	for _, tc := range []struct {
		name         string
		vulnerable   bool
		wantObserved bool
	}{
		{"vulnerable", true, true},
		{"parameterized", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/" {
					fmt.Fprint(w, `<a href="/sql.php?item=1">Fixture</a>`)
					return
				}
				if r.URL.Path != "/sql.php" {
					http.NotFound(w, r)
					return
				}
				v := r.URL.Query().Get("item")
				switch v {
				case "1", "1 AND 1=1":
					fmt.Fprint(w, "LAB_ROW")
				case "1 AND 1=2":
					if tc.vulnerable {
						fmt.Fprint(w, "LAB_NO_ROW")
					} else {
						fmt.Fprint(w, "LAB_ROW")
					}
				default:
					w.WriteHeader(http.StatusUnprocessableEntity)
					fmt.Fprint(w, "INVALID_LAB_INPUT")
				}
			}))
			defer srv.Close()
			rep, err := Run(context.Background(), Config{
				Target: srv.URL + "/", Scope: "host", Active: true, AuthorizeLab: true,
				DisableAutoProbes: true, MaxPages: 4, MaxRequests: 60, MaxActiveRequests: 20,
				RulesDir: t.TempDir(), WorkflowsDir: filepath.Join("..", "..", "workflows"),
			})
			if err != nil {
				t.Fatal(err)
			}
			if rep.Status != "completed" {
				t.Fatalf("scan status=%s errors=%v", rep.Status, rep.Errors)
			}
			seen := false
			for _, a := range rep.ParameterAssessments {
				if a.Workflow == "generic-sql-get" && a.Parameter == "item" {
					seen = true
					if a.Evidence == nil {
						t.Fatalf("missing SQL evidence: %+v", a)
					}
					if a.Evidence.DifferentialObserved != tc.wantObserved {
						t.Fatalf("wrong evidence: %+v", a)
					}
					if a.Outcome == "inconclusive" {
						t.Fatalf("unexpected inconclusive: %+v", a)
					}
				}
			}
			if !seen {
				t.Fatalf("automatic SQL assessment missing: %+v", rep.ParameterAssessments)
			}
		})
	}
}

func TestP387RejectedNumericControlsStayInconclusive(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			fmt.Fprint(w, `<a href="/sql.php?item=1">Fixture</a>`)
		case "/sql.php":
			if r.URL.Query().Get("item") != "1" {
				w.WriteHeader(422)
				fmt.Fprint(w, "INVALID")
				return
			}
			fmt.Fprint(w, "LAB_ROW")
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	rep, err := Run(context.Background(), Config{Target: srv.URL + "/", Scope: "host", Active: true, AuthorizeLab: true, DisableAutoProbes: true, MaxPages: 4, MaxRequests: 60, MaxActiveRequests: 20, RulesDir: t.TempDir(), WorkflowsDir: filepath.Join("..", "..", "workflows")})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Status != "completed" {
		t.Fatalf("input rejection cannot abort scan: %s %v", rep.Status, rep.Errors)
	}
	for _, a := range rep.ParameterAssessments {
		if a.Workflow == "generic-sql-get" && a.Parameter == "item" {
			if a.Outcome != "inconclusive" || a.Evidence == nil || a.Evidence.FailureHTTPStatus != 422 {
				t.Fatalf("incorrect rejection outcome: %+v", a)
			}
			return
		}
	}
	t.Fatal("missing inconclusive SQL assessment")
}
