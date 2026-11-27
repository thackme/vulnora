package authdiscovery

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func sqlFixture(t *testing.T, different bool, semantic ...bool) (*httptest.Server, Options) {
	t.Helper()
	t.Setenv("VULNORA_USERNAME", "testuser")
	t.Setenv("VULNORA_PASSWORD", "testpass")
	mux := http.NewServeMux()
	mux.HandleFunc("/dvwa/login.php", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.Method == "POST" && r.FormValue("username") == "testuser" && r.FormValue("password") == "testpass" {
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "test", Path: "/"})
			http.Redirect(w, r, "/dvwa/index.php", 302)
			return
		}
		fmt.Fprint(w, `<form action="login.php" method="post"><input name="username"><input type="password" name="password"><input name="Login" type="submit" value="Login"></form>`)
	})
	auth := func(w http.ResponseWriter, r *http.Request) bool {
		c, e := r.Cookie("session")
		if e != nil || c.Value != "test" {
			http.Redirect(w, r, "/dvwa/login.php", 302)
			return false
		}
		return true
	}
	mux.HandleFunc("/dvwa/index.php", func(w http.ResponseWriter, r *http.Request) {
		if !auth(w, r) {
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<a href="vulnerabilities/sqli/">SQL</a>`)
	})
	mux.HandleFunc("/dvwa/vulnerabilities/sqli/", func(w http.ResponseWriter, r *http.Request) {
		if !auth(w, r) {
			return
		}
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Query().Has("id") {
			v := r.URL.Query().Get("id")
			if !different {
				fmt.Fprint(w, "same")
				return
			}
			if len(semantic) > 0 && semantic[0] {
				fmt.Fprint(w, `<p>Submitted: `+v+`</p>`)
				if !strings.Contains(v, "1=2") && v != "99999" {
					fmt.Fprint(w, `<pre>ID: `+v+`<br />First name: admin<br />Surname: admin</pre>`)
				}
				return
			}
			if strings.Contains(v, "1=2") || v == "99999" {
				fmt.Fprint(w, "missing")
			} else {
				fmt.Fprint(w, "row")
			}
			return
		}
		fmt.Fprint(w, `<form method="get" action="/dvwa/vulnerabilities/sqli/"><input name="id"></form>`)
	})
	server := httptest.NewServer(mux)
	base := server.URL + "/dvwa/"
	opt := Options{Target: base, LoginURL: base + "login.php", VerifyURL: base + "index.php", Authorized: true, MaxPages: 10, UsernameEnv: "VULNORA_USERNAME", PasswordEnv: "VULNORA_PASSWORD", SQLCheck: &SQLCheckOptions{Endpoint: base + "vulnerabilities/sqli/", Parameter: "id", ReferenceID: "1", MissingID: "99999", Approved: true}}
	return server, opt
}
func TestAuthenticatedSQLConfirmedAndControls(t *testing.T) {
	s, opt := sqlFixture(t, true)
	defer s.Close()
	r, e := Run(context.Background(), opt)
	if e != nil {
		t.Fatal(e)
	}
	if !r.Authenticated || r.SQLAssessment == nil || r.SQLAssessment.Outcome != "differential_observed" || r.SQLAssessment.Requests != 4 || len(r.SQLAssessment.BodySHA256) != 4 {
		t.Fatalf("unexpected %+v", r.SQLAssessment)
	}
	if len(r.Forms) != 1 || r.Requests < 7 {
		t.Fatalf("missing discovery/evidence: %+v", r)
	}
}
func TestAuthenticatedSQLInconclusiveAndNoAuthorization(t *testing.T) {
	s, opt := sqlFixture(t, false)
	defer s.Close()
	r, e := Run(context.Background(), opt)
	if e != nil {
		t.Fatal(e)
	}
	if r.SQLAssessment == nil || r.SQLAssessment.Outcome != "inconclusive" {
		t.Fatalf("false positive %+v", r.SQLAssessment)
	}
	opt.SQLCheck.Approved = false
	r, e = Run(context.Background(), opt)
	if e == nil || r.Requests != 0 {
		t.Fatalf("missing active approval must block before network: %+v %v", r, e)
	}
	opt.SQLCheck.Approved = true
	opt.SQLCheck.Endpoint = opt.Target + "unobserved/"
	r, e = Run(context.Background(), opt)
	if e == nil || r.SQLAssessment != nil {
		t.Fatalf("undiscovered endpoint must reject: %+v %v", r, e)
	}
}

// A real GET form may require its named submit control before PHP processes the input.
func TestSQLCheckPreservesSubmitControl(t *testing.T) {
	t.Setenv("VULNORA_USERNAME", "u")
	t.Setenv("VULNORA_PASSWORD", "p")
	mux := http.NewServeMux()
	mux.HandleFunc("/dvwa/login.php", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.Method == "POST" {
			http.SetCookie(w, &http.Cookie{Name: "s", Value: "1", Path: "/"})
			http.Redirect(w, r, "/dvwa/index.php", 302)
			return
		}
		fmt.Fprint(w, `<form method="post" action="login.php"><input name="username"><input name="password" type="password"></form>`)
	})
	check := func(w http.ResponseWriter, r *http.Request) bool {
		if c, e := r.Cookie("s"); e != nil || c.Value != "1" {
			http.Redirect(w, r, "/dvwa/login.php", 302)
			return false
		}
		return true
	}
	mux.HandleFunc("/dvwa/index.php", func(w http.ResponseWriter, r *http.Request) {
		if !check(w, r) {
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<a href="vulnerabilities/sqli/">SQL</a>`)
	})
	mux.HandleFunc("/dvwa/vulnerabilities/sqli/", func(w http.ResponseWriter, r *http.Request) {
		if !check(w, r) {
			return
		}
		w.Header().Set("Content-Type", "text/html")
		if !r.URL.Query().Has("id") {
			fmt.Fprint(w, `<form method="get"><input name="id"><input type="submit" name="Submit" value="Submit"></form>`)
			return
		}
		if r.URL.Query().Get("Submit") != "Submit" {
			fmt.Fprint(w, "not submitted")
			return
		}
		v := r.URL.Query().Get("id")
		if strings.Contains(v, "1=2") || v == "99999" {
			fmt.Fprint(w, "missing")
		} else {
			fmt.Fprint(w, "row")
		}
	})
	s := httptest.NewServer(mux)
	defer s.Close()
	base := s.URL + "/dvwa/"
	r, e := Run(context.Background(), Options{Target: base, LoginURL: base + "login.php", VerifyURL: base + "index.php", Authorized: true, UsernameEnv: "VULNORA_USERNAME", PasswordEnv: "VULNORA_PASSWORD", SQLCheck: &SQLCheckOptions{Endpoint: base + "vulnerabilities/sqli/", Parameter: "id", ReferenceID: "1", MissingID: "99999", Approved: true}})
	if e != nil || r.SQLAssessment == nil || r.SQLAssessment.FormSubmitField != "Submit" || r.SQLAssessment.Outcome != "differential_observed" {
		t.Fatalf("submit not preserved: %+v err=%v", r.SQLAssessment, e)
	}
}

func TestSQLCheckNeverFollowsProbeRedirect(t *testing.T) {
	t.Setenv("VULNORA_USERNAME", "u")
	t.Setenv("VULNORA_PASSWORD", "p")
	mux := http.NewServeMux()
	mux.HandleFunc("/dvwa/login.php", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.Method == "POST" {
			http.SetCookie(w, &http.Cookie{Name: "s", Value: "1", Path: "/"})
			http.Redirect(w, r, "/dvwa/index.php", 302)
			return
		}
		fmt.Fprint(w, `<form method="post" action="login.php"><input name="username"><input type="password" name="password"></form>`)
	})
	check := func(r *http.Request) bool { c, e := r.Cookie("s"); return e == nil && c.Value == "1" }
	mux.HandleFunc("/dvwa/index.php", func(w http.ResponseWriter, r *http.Request) {
		if !check(r) {
			http.Redirect(w, r, "/dvwa/login.php", 302)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<a href="vulnerabilities/sqli/">SQL</a>`)
	})
	mux.HandleFunc("/dvwa/vulnerabilities/sqli/", func(w http.ResponseWriter, r *http.Request) {
		if !check(r) {
			http.Redirect(w, r, "/dvwa/login.php", 302)
			return
		}
		if r.URL.Query().Has("id") {
			http.Redirect(w, r, "/dvwa/login.php", 302)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<form method="get"><input name="id"></form>`)
	})
	s := httptest.NewServer(mux)
	defer s.Close()
	base := s.URL + "/dvwa/"
	r, e := Run(context.Background(), Options{Target: base, LoginURL: base + "login.php", VerifyURL: base + "index.php", Authorized: true, UsernameEnv: "VULNORA_USERNAME", PasswordEnv: "VULNORA_PASSWORD", SQLCheck: &SQLCheckOptions{Endpoint: base + "vulnerabilities/sqli/", Parameter: "id", ReferenceID: "1", MissingID: "99999", Approved: true}})
	if e != nil || r.SQLAssessment == nil || !r.SQLAssessment.RedirectDetected || r.SQLAssessment.Outcome != "inconclusive" || r.SQLAssessment.Requests != 1 || r.SQLAssessment.HTTPStatuses[0] != 302 {
		t.Fatalf("redirect incorrectly accepted: %+v err=%v", r.SQLAssessment, e)
	}
}

// Semantic verification must work even when each HTML page reflects a different input.
func TestAuthenticatedSQLSemanticDifferential(t *testing.T) {
	server, opt := sqlFixture(t, true, true)
	defer server.Close()
	opt.SQLCheck.RecordPattern = dvwaRecordRE
	result, err := Run(context.Background(), opt)
	if err != nil {
		t.Fatal(err)
	}
	assessment := result.SQLAssessment
	if assessment == nil || assessment.Outcome != "semantic_differential_observed" || assessment.SemanticEvidence == nil || !assessment.SemanticEvidence.ControlRelationshipVerified || assessment.Requests != 4 {
		t.Fatalf("semantic result %+v err=%v", assessment, err)
	}
	if assessment.BodySHA256[0] == assessment.BodySHA256[1] {
		t.Fatal("expected different full-page hashes from reflected input")
	}
}
