package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeSQLConfig(t *testing.T, v any) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "form.json")
	b, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(p, b, 0600); e != nil {
		t.Fatal(e)
	}
	return p
}
func TestV0932ConfiguredFormFieldSecretNeverReported(t *testing.T) {
	const secret = "VULNORA_TEST_ONLY_PRIVATE_FORM_VALUE_1729"
	t.Setenv("VULNORA_TEST_FORM_PASSWORD", secret)
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Query().Get("page") != "user-info.php" {
			http.Error(w, "wrong page", 400)
			return
		}
		username := r.URL.Query().Get("username")
		if username == "" {
			fmt.Fprint(w, `<form method="GET" action="/index.php?page=user-info.php"><input name="username" type="text"><input name="password" type="password" required><button type="submit" name="submit">Go</button></form>`)
			return
		}
		requests++
		if r.URL.Query().Get("password") != secret || r.URL.Query().Get("submit") != "Go" {
			fmt.Fprint(w, "MISSING FORM FIELDS")
			return
		}
		if username == "knownuser' AND '1'='2" {
			fmt.Fprint(w, "BASELINE_OK:NO ROWS")
			return
		}
		fmt.Fprint(w, "BASELINE_OK:ROW FOUND")
	}))
	defer srv.Close()
	config := writeSQLConfig(t, sqlFormConfigFile{Forms: []sqlFormEntry{{Action: srv.URL + "/index.php?page=user-info.php", BaselineContains: "BASELINE_OK", TestParameter: "username", BaselineValue: "knownuser", Fields: map[string]sqlFieldSource{"password": {Env: "VULNORA_TEST_FORM_PASSWORD"}, "submit": {Literal: "Go"}}}}})
	cfg := Config{Target: srv.URL + "/index.php?page=user-info.php", Scope: "path", MaxPages: 1, MaxRequests: 16, Active: true, DisableAutoProbes: true, SQLFormValuesFile: config, RulesDir: t.TempDir(), WorkflowsDir: filepath.Join("..", "..", "workflows"), WorkflowIDs: []string{"generic-sql-get"}}
	rep, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.ParameterAssessments) != 1 {
		t.Fatalf("assessments=%+v errors=%v", rep.ParameterAssessments, rep.Errors)
	}
	a := rep.ParameterAssessments[0]
	if !strings.Contains(a.URL, "username=knownuser") {
		t.Fatalf("non-secret baseline not used: %s", a.URL)
	}
	if a.Outcome != "observed" || !a.BaselineMarkerMatched || len(a.ConfiguredFormFields) != 2 || len(a.FormContextLimitations) != 0 || a.Evidence == nil || !a.Evidence.DifferentialObserved || requests != 6 {
		t.Fatalf("assessment=%+v requests=%d errors=%v", a, requests, rep.Errors)
	}
	raw, _ := json.Marshal(rep)
	if strings.Contains(string(raw), secret) || strings.Contains(string(raw), "VULNORA_TEST_FORM_PASSWORD") {
		t.Fatal("sensitive form value or environment name leaked into report")
	}
}
func TestV0932BaselineMarkerFailureIsInconclusive(t *testing.T) {
	t.Setenv("VULNORA_TEST_FORM_PASSWORD", "lab-secret")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Query().Get("username") == "" {
			fmt.Fprint(w, `<form method="GET" action="/index.php?page=user-info.php"><input name="username"><input type="password" name="password"></form>`)
			return
		}
		fmt.Fprint(w, "LOGIN FAILED")
	}))
	defer srv.Close()
	config := writeSQLConfig(t, sqlFormConfigFile{Forms: []sqlFormEntry{{Action: srv.URL + "/index.php?page=user-info.php", BaselineContains: "VALID USER DETAILS", Fields: map[string]sqlFieldSource{"password": {Env: "VULNORA_TEST_FORM_PASSWORD"}}}}})
	cfg := Config{Target: srv.URL + "/index.php?page=user-info.php", Scope: "path", MaxPages: 1, MaxRequests: 16, Active: true, DisableAutoProbes: true, SQLFormValuesFile: config, RulesDir: t.TempDir(), WorkflowsDir: filepath.Join("..", "..", "workflows"), WorkflowIDs: []string{"generic-sql-get"}}
	rep, e := Run(context.Background(), cfg)
	if e != nil {
		t.Fatal(e)
	}
	if len(rep.ParameterAssessments) != 1 || rep.ParameterAssessments[0].Outcome != "inconclusive" || rep.Stats.SQLControlGets != 0 {
		t.Fatalf("assessments=%+v stats=%+v errors=%+v", rep.ParameterAssessments, rep.Stats, rep.Errors)
	}
}
func TestV0932MissingEnvironmentFailsClosed(t *testing.T) {
	config := writeSQLConfig(t, sqlFormConfigFile{Forms: []sqlFormEntry{{Action: "http://127.0.0.1/index.php", BaselineContains: "VALID", Fields: map[string]sqlFieldSource{"password": {Env: "VULNORA_DEFINITELY_UNDEFINED_932"}}}}})
	_, err := loadSQLFormValues(config)
	if err == nil {
		t.Fatal("missing required environment variable accepted")
	}
}
