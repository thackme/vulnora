package authdiscovery

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadSQLStrategiesValidation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "strats.json")
	cases := []struct {
		data string
		good bool
	}{
		{`{"strategies":[{"name":"numeric_and"},{"name":"string_and"}]}`, true},
		{`{"strategies":[{"name":"unknown"}]}`, false},
		{`{"strategies":[{"name":"numeric_and"},{"name":"numeric_and"}]}`, false},
		{`{"strategies":[]}`, false},
		{`{"strategies":[{"name":"numeric_and"}],"arbitrary_payload":"x"}`, false},
	}
	for _, tc := range cases {
		if err := os.WriteFile(path, []byte(tc.data), 0600); err != nil {
			t.Fatal(err)
		}
		_, err := LoadSQLStrategies(path)
		if (err == nil) != tc.good {
			t.Fatalf("load %s: %v", tc.data, err)
		}
	}
	if err := os.WriteFile(path, append([]byte{0xef, 0xbb, 0xbf}, []byte(cases[0].data)...), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSQLStrategies(path); err != nil {
		t.Fatal(err)
	}
}

// Emulates a quoted SQL value: numerical AND payloads are treated as ordinary
// string prefixes; only a well-formed quote-context predicate alters records.
func TestSQLStrategiesSelectQuoteContextWithSemanticProof(t *testing.T) {
	t.Setenv("VULNORA_USERNAME", "testuser")
	t.Setenv("VULNORA_PASSWORD", "testpass")
	mux := http.NewServeMux()
	auth := func(w http.ResponseWriter, r *http.Request) bool {
		c, e := r.Cookie("session")
		if e != nil || c.Value != "test" {
			http.Redirect(w, r, "/dvwa/login.php", http.StatusFound)
			return false
		}
		return true
	}
	mux.HandleFunc("/dvwa/login.php", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.Method == "POST" && r.FormValue("username") == "testuser" && r.FormValue("password") == "testpass" {
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "test", Path: "/"})
			http.Redirect(w, r, "/dvwa/index.php", 302)
			return
		}
		fmt.Fprint(w, `<form action="login.php" method="post"><input name="username"><input name="password" type="password"><input name="Login" type="submit" value="Login"></form>`)
	})
	mux.HandleFunc("/dvwa/index.php", func(w http.ResponseWriter, r *http.Request) {
		if !auth(w, r) {
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<a href="vulnerabilities/sqli/">SQL</a>`)
	})
	probes := []string{}
	mux.HandleFunc("/dvwa/vulnerabilities/sqli/", func(w http.ResponseWriter, r *http.Request) {
		if !auth(w, r) {
			return
		}
		w.Header().Set("Content-Type", "text/html")
		if !r.URL.Query().Has("id") {
			fmt.Fprint(w, `<form method="get"><input name="id"><input name="Submit" value="Submit" type="submit"></form>`)
			return
		}
		input := r.URL.Query().Get("id")
		probes = append(probes, input)
		fmt.Fprintf(w, `<p>Request: %s</p>`, input)
		// The numeric-style false predicate doesn't escape the SQL string.
		if input != "99999" && !strings.Contains(input, "' AND '1'='2") {
			fmt.Fprint(w, `First name: Alice<br />Surname: Smith`)
		}
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	base := server.URL + "/dvwa/"
	opts := Options{Target: base, LoginURL: base + "login.php", VerifyURL: base + "index.php", Authorized: true, MaxPages: 5, UsernameEnv: "VULNORA_USERNAME", PasswordEnv: "VULNORA_PASSWORD", SQLCheck: &SQLCheckOptions{
		Endpoint: base + "vulnerabilities/sqli/", Parameter: "id", ReferenceID: "1", MissingID: "99999", Approved: true,
		RecordPattern: `(?is)First name:\s*([^<]+)<br\s*/?>Surname:\s*([^<]+)`,
		Strategies:    []SQLStrategy{{Name: "numeric_and"}, {Name: "string_and"}, {Name: "string_and_comment"}},
	}}
	result, err := Run(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	assessment := result.SQLAssessment
	if assessment == nil || assessment.Outcome != "semantic_differential_observed" || assessment.SelectedStrategy != "string_and" || assessment.Requests != 8 || len(assessment.StrategyResults) != 2 {
		t.Fatalf("invalid strategy result: %+v", assessment)
	}
	if len(probes) != 8 || !strings.Contains(probes[6], "' AND '1'='2") {
		t.Fatalf("unexpected probe sequence count=%d", len(probes))
	}
}

func TestSQLStrategiesNoFalsePositiveAndBudget(t *testing.T) {
	s, opt := sqlFixture(t, false, true)
	defer s.Close()
	opt.SQLCheck.Strategies = []SQLStrategy{{Name: "numeric_and"}, {Name: "string_and"}, {Name: "string_and_comment"}}
	opt.SQLCheck.RecordPattern = `(?is)First name:\s*([^<]+)<br\s*/?>Surname:\s*([^<]+)`
	result, err := Run(context.Background(), opt)
	if err != nil {
		t.Fatal(err)
	}
	a := result.SQLAssessment
	if a == nil || a.Outcome != "inconclusive" || a.Requests != 12 || len(a.StrategyResults) != 3 {
		t.Fatalf("false positive or budget broken: %+v", a)
	}
}
