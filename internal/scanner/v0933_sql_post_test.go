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

func TestV0933POSTApprovedReadOnlyPositiveAndSecretRedaction(t *testing.T) {
	const secret = "VULNORA_TEST_ONLY_933_SECRET"
	t.Setenv("VULNORA_POST_PASSWORD", secret)
	posts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Query().Get("page") != "lookup.php" {
			http.Error(w, "wrong route", 400)
			return
		}
		if r.Method == "GET" {
			fmt.Fprint(w, `<form method="POST" action="/index.php?page=lookup.php"><input type="text" name="username" required><input type="password" name="password" required><button type="submit" name="submit">Lookup</button></form>`)
			return
		}
		posts++
		if r.Method != "POST" || r.FormValue("password") != secret || r.FormValue("submit") != "Lookup" {
			fmt.Fprint(w, "INVALID")
			return
		}
		name := r.FormValue("username")
		if name == "known' AND '1'='2" {
			fmt.Fprint(w, "NO RECORDS")
			return
		}
		fmt.Fprint(w, "FOUND_ACCOUNT_MARKER")
	}))
	defer srv.Close()
	config := writeSQLConfig(t, sqlFormConfigFile{Forms: []sqlFormEntry{{Action: srv.URL + "/index.php?page=lookup.php", Method: "POST", PostReadOnly: true, BaselineContains: "FOUND_ACCOUNT_MARKER", TestParameter: "username", BaselineValue: "known", Fields: map[string]sqlFieldSource{"password": {Env: "VULNORA_POST_PASSWORD"}, "submit": {Literal: "Lookup"}}}}})
	cfg := Config{Target: srv.URL + "/index.php?page=lookup.php", Scope: "path", MaxPages: 1, MaxRequests: 12, Active: true, DisableAutoProbes: true, SQLFormValuesFile: config, RulesDir: t.TempDir(), WorkflowsDir: filepath.Join("..", "..", "workflows"), WorkflowIDs: []string{"generic-sql-post"}}
	rep, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if posts != 6 || rep.Stats.SQLControlPosts != 6 || len(rep.ParameterAssessments) != 1 || rep.ParameterAssessments[0].Outcome != "observed" || !containsObservationRule(rep.Observations, "generic-sql-post") {
		t.Fatalf("posts=%d report=%+v assessments=%+v errors=%+v", posts, rep.Stats, rep.ParameterAssessments, rep.Errors)
	}
	data, _ := json.Marshal(rep)
	if strings.Contains(string(data), secret) || strings.Contains(string(data), "VULNORA_POST_PASSWORD") {
		t.Fatal("private value leaked")
	}
}
func TestV0933POSTRequiresExplicitReadOnlyApproval(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<form method="POST" action="/index.php"><input name="username" type="text"></form>`)
	}))
	defer srv.Close()
	cfg := Config{Target: srv.URL + "/index.php", Scope: "path", MaxPages: 1, MaxRequests: 10, Active: true, DisableAutoProbes: true, RulesDir: t.TempDir(), WorkflowsDir: filepath.Join("..", "..", "workflows"), WorkflowIDs: []string{"generic-sql-post"}}
	rep, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Stats.SQLControlPosts != 0 || rep.Stats.ActiveRequests != 0 || rep.Stats.WorkflowsSkipped == 0 {
		t.Fatalf("unsafe POST was not skipped: %+v", rep.Stats)
	}
}
func TestV0933POSTConfigRejectsNoApproval(t *testing.T) {
	config := writeSQLConfig(t, sqlFormConfigFile{Forms: []sqlFormEntry{{Action: "http://127.0.0.1/index.php", Method: "POST", BaselineContains: "FOUND", TestParameter: "username", BaselineValue: "known", Fields: map[string]sqlFieldSource{"submit": {Literal: "Lookup"}}}}})
	if _, err := loadSQLFormValues(config); err == nil {
		t.Fatal("POST without read-only approval accepted")
	}
}
func TestV0933POSTConfigRejectsMissingBaseline(t *testing.T) {
	config := writeSQLConfig(t, sqlFormConfigFile{Forms: []sqlFormEntry{{Action: "http://127.0.0.1/index.php", Method: "POST", PostReadOnly: true, BaselineContains: "FOUND", Fields: map[string]sqlFieldSource{"submit": {Literal: "Lookup"}}}}})
	if _, err := loadSQLFormValues(config); err == nil {
		t.Fatal("POST without baseline accepted")
	}
}

func TestV0933POSTSeparateActionNegativeAndBudget(t *testing.T) {
	posts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.Method == "GET" && r.URL.Path == "/form.php" {
			fmt.Fprint(w, `<form method="POST" action="/search.php"><input type="text" name="term" required><input type="hidden" name="mode" value="lookup"><button name="submit" type="submit">Search</button></form>`)
			return
		}
		if r.Method == "POST" && r.URL.Path == "/search.php" {
			posts++
			fmt.Fprint(w, "RESULTS_OK")
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	config := writeSQLConfig(t, sqlFormConfigFile{Forms: []sqlFormEntry{{Action: srv.URL + "/search.php", Method: "POST", PostReadOnly: true, BaselineContains: "RESULTS_OK", TestParameter: "term", BaselineValue: "known", Fields: map[string]sqlFieldSource{"mode": {Literal: "lookup"}, "submit": {Literal: "Search"}}}}})
	cfg := Config{Target: srv.URL + "/form.php", Scope: "host", MaxPages: 1, MaxRequests: 10, Active: true, DisableAutoProbes: true, SQLFormValuesFile: config, RulesDir: t.TempDir(), WorkflowsDir: filepath.Join("..", "..", "workflows"), WorkflowIDs: []string{"generic-sql-post"}}
	report, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if posts != 6 || len(report.ParameterAssessments) != 1 || report.ParameterAssessments[0].Outcome != "not_observed" || len(report.Observations) != 0 {
		t.Fatalf("posts=%d assessments=%+v forms=%+v skips=%+v errors=%+v", posts, report.ParameterAssessments, report.Forms, report.SkippedWorkflows, report.Errors)
	}
	posts = 0
	cfg.MaxRequests = 5
	report, err = Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if posts != 0 || report.Stats.SQLControlPosts != 0 || len(report.ParameterAssessments) != 1 || report.ParameterAssessments[0].Outcome != "skipped" {
		t.Fatalf("budget violation: posts=%d assessments=%+v", posts, report.ParameterAssessments)
	}
}
func TestV0933POSTForbiddenBaselineMarkerStopsControls(t *testing.T) {
	posts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.Method == "GET" {
			fmt.Fprint(w, `<form method="POST" action="/form.php"><input name="term" type="text" required><button name="submit" type="submit">Search</button></form>`)
			return
		}
		posts++
		fmt.Fprint(w, "FOUND RECORD BUT ACCESS DENIED")
	}))
	defer srv.Close()
	config := writeSQLConfig(t, sqlFormConfigFile{Forms: []sqlFormEntry{{Action: srv.URL + "/form.php", Method: "POST", PostReadOnly: true, BaselineContains: "FOUND RECORD", BaselineNotContains: "ACCESS DENIED", TestParameter: "term", BaselineValue: "known", Fields: map[string]sqlFieldSource{"submit": {Literal: "Search"}}}}})
	cfg := Config{Target: srv.URL + "/form.php", Scope: "path", MaxPages: 1, MaxRequests: 12, Active: true, DisableAutoProbes: true, SQLFormValuesFile: config, RulesDir: t.TempDir(), WorkflowsDir: filepath.Join("..", "..", "workflows"), WorkflowIDs: []string{"generic-sql-post"}}
	report, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if posts != 1 || len(report.ParameterAssessments) != 1 || report.ParameterAssessments[0].Outcome != "inconclusive" || report.ParameterAssessments[0].BaselineMarkerMatched {
		t.Fatalf("baseline failure: posts=%d assessments=%+v forms=%+v skips=%+v", posts, report.ParameterAssessments, report.Forms, report.SkippedWorkflows)
	}
}

func TestV09331SelectPOSTNumericPositive(t *testing.T) {
	posts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.Method == "GET" {
			fmt.Fprint(w, `<form method="POST" action="/sqli/"><select name="id"><option value="1">1</option></select><input type="submit" name="Submit" value="Submit"></form>`)
			return
		}
		posts++
		if r.FormValue("Submit") != "Submit" {
			fmt.Fprint(w, "BAD SUBMIT")
			return
		}
		if r.FormValue("id") == "1 AND 1=2" {
			fmt.Fprint(w, "NO RESULT")
			return
		}
		fmt.Fprint(w, "First name: Jim")
	}))
	defer srv.Close()
	config := writeSQLConfig(t, sqlFormConfigFile{Forms: []sqlFormEntry{{Action: srv.URL + "/sqli/", Method: "POST", PostReadOnly: true, SQLControlStyle: "numeric", TestParameter: "id", BaselineValue: "1", BaselineContains: "First name:", Fields: map[string]sqlFieldSource{"Submit": {Literal: "Submit"}}}}})
	cfg := Config{Target: srv.URL + "/sqli/", Scope: "path", MaxPages: 1, MaxRequests: 12, Active: true, DisableAutoProbes: true, SQLFormValuesFile: config, RulesDir: t.TempDir(), WorkflowsDir: filepath.Join("..", "..", "workflows"), WorkflowIDs: []string{"generic-sql-post"}}
	rep, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if posts != 6 || rep.Stats.SQLControlPosts != 6 || len(rep.ParameterAssessments) != 1 || rep.ParameterAssessments[0].Outcome != "observed" {
		t.Fatalf("posts=%d stats=%+v assessments=%+v skips=%+v errors=%+v", posts, rep.Stats, rep.ParameterAssessments, rep.SkippedWorkflows, rep.Errors)
	}
}
func TestV09331NumericRejectsNonNumericBaseline(t *testing.T) {
	config := writeSQLConfig(t, sqlFormConfigFile{Forms: []sqlFormEntry{{Action: "http://127.0.0.1/sqli/", Method: "POST", PostReadOnly: true, SQLControlStyle: "numeric", TestParameter: "id", BaselineValue: "admin", BaselineContains: "FOUND", Fields: map[string]sqlFieldSource{"Submit": {Literal: "Submit"}}}}})
	if _, err := loadSQLFormValues(config); err == nil {
		t.Fatal("nonnumeric baseline accepted")
	}
}

func containsObservationRule(items []Finding, rule string) bool {
 for _,item:=range items {if item.RuleID==rule{return true}}
 return false
}
