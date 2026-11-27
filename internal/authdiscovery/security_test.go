package authdiscovery

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func securityFixture(t *testing.T, verifyLow bool) (*httptest.Server, Options, *int) {
	t.Helper()
	t.Setenv("VULNORA_USERNAME", "u")
	t.Setenv("VULNORA_PASSWORD", "p")
	probes := 0
	mux := http.NewServeMux()
	check := func(w http.ResponseWriter, r *http.Request) bool {
		sess, e := r.Cookie("sess")
		if e != nil || sess.Value != "valid" {
			http.Redirect(w, r, "/dvwa/login.php", http.StatusFound)
			return false
		}
		return true
	}
	mux.HandleFunc("/dvwa/login.php", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			http.SetCookie(w, &http.Cookie{Name: "sess", Value: "valid", Path: "/"})
			http.SetCookie(w, &http.Cookie{Name: "security", Value: "high", Path: "/"})
			http.Redirect(w, r, "/dvwa/index.php", 302)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<form action="login.php" method="post"><input name="username"><input name="password" type="password"></form>`)
	})
	mux.HandleFunc("/dvwa/index.php", func(w http.ResponseWriter, r *http.Request) {
		if !check(w, r) {
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<a href="vulnerabilities/sqli/">SQL</a>`)
	})
	mux.HandleFunc("/dvwa/security.php", func(w http.ResponseWriter, r *http.Request) {
		if !check(w, r) {
			return
		}
		w.Header().Set("Content-Type", "text/html")
		if r.Method == "POST" {
			if verifyLow && r.PostFormValue("security") == "low" && r.PostFormValue("seclev_submit") == "Submit" {
				http.SetCookie(w, &http.Cookie{Name: "security", Value: "low", Path: "/"})
			}
			http.Redirect(w, r, "/dvwa/security.php", http.StatusFound)
			return
		}
		cookie, e := r.Cookie("security")
		active := "high"
		if e == nil && cookie.Value == "low" {
			active = "low"
		}
		fmt.Fprintf(w, `<p>Security Level: %s</p><form action="security.php" method="post"><select name="security"><option value="low">Low</option><option value="high">High</option></select><input type="submit" name="seclev_submit" value="Submit"></form>`, active)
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
		probes++
		v := r.URL.Query().Get("id")
		if v == "99999" || strings.Contains(v, "1=2") {
			fmt.Fprint(w, "missing")
		} else {
			fmt.Fprint(w, "row")
		}
	})
	server := httptest.NewServer(mux)
	base := server.URL + "/dvwa/"
	opt := Options{Target: base, LoginURL: base + "login.php", VerifyURL: base + "index.php", Authorized: true, MaxPages: 10, UsernameEnv: "VULNORA_USERNAME", PasswordEnv: "VULNORA_PASSWORD", SecurityLevel: "low", SQLCheck: &SQLCheckOptions{Endpoint: base + "vulnerabilities/sqli/", Parameter: "id", ReferenceID: "1", MissingID: "99999", Approved: true}}
	return server, opt, &probes
}
func TestSecurityLowVerifiedBeforeSQL(t *testing.T) {
	s, opt, probes := securityFixture(t, true)
	defer s.Close()
	r, e := Run(context.Background(), opt)
	if e != nil {
		t.Fatal(e)
	}
	if r.SecurityAssessment == nil || r.SecurityAssessment.Outcome != "verified" || r.SQLAssessment == nil || r.SQLAssessment.Outcome != "differential_observed" || *probes != 4 {
		t.Fatalf("unexpected: security=%+v sql=%+v probes=%d", r.SecurityAssessment, r.SQLAssessment, *probes)
	}
}
func TestSecurityLowUnverifiedPreventsSQL(t *testing.T) {
	s, opt, probes := securityFixture(t, false)
	defer s.Close()
	r, e := Run(context.Background(), opt)
	if e != nil {
		t.Fatal(e)
	}
	if r.SecurityAssessment == nil || r.SecurityAssessment.Outcome != "unverified" || r.SQLAssessment == nil || r.SQLAssessment.Requests != 0 || *probes != 0 {
		t.Fatalf("unexpected: security=%+v sql=%+v probes=%d", r.SecurityAssessment, r.SQLAssessment, *probes)
	}
	opt.SQLCheck.Approved = false
	r, e = Run(context.Background(), opt)
	if e == nil || r.Requests != 0 {
		t.Fatalf("must reject without approval: %v %+v", e, r)
	}
}
func TestSecurityLevelRejectsOtherValues(t *testing.T) {
	s, opt, _ := securityFixture(t, true)
	defer s.Close()
	opt.SecurityLevel = "high"
	r, e := Run(context.Background(), opt)
	if e == nil || r.Requests != 0 {
		t.Fatalf("should reject: %+v %v", r, e)
	}
}
func TestSecurityPageLowParsing(t *testing.T) {
	for _, tt := range []struct {
		html     string
		expected bool
	}{
		{`<p>Security Level: low</p>`, true},
		{`<option value="low" selected="selected">Low</option>`, true},
		{`<option value="low">Low</option><option value="high" selected>High</option>`, false},
		{`<p>Security Level: high</p><option value="low" selected>Low</option>`, false},
		{`<p>Please choose low</p>`, false},
	} {
		if got := securityPageConfirmsLow(tt.html); got != tt.expected {
			t.Errorf("%s: got %v expected %v", tt.html, got, tt.expected)
		}
	}
}

func TestSecurityFormRequiresUnambiguousApprovedLowSelection(t *testing.T) {
	scope, err := parseURL("http://127.0.0.1:8080/dvwa/")
	if err != nil {
		t.Fatal(err)
	}
	page, err := parseURL("http://127.0.0.1:8080/dvwa/security.php")
	if err != nil {
		t.Fatal(err)
	}
	cases := []string{
		`<form method="post"><select name="security"><option value="high">High</option></select><input type="submit" name="seclev_submit"></form>`,
		`<form method="post" action="http://192.168.56.10/dvwa/security.php"><select name="security"><option value="low">Low</option></select></form>`,
		`<form method="post"><select name="security"><option value="low">Low</option></select></form><form method="post"><select name="security"><option value="low">Low</option></select></form>`,
	}
	for _, body := range cases {
		if _, _, err := securityFormSubmission(page, body, scope); err == nil {
			t.Errorf("unsafe/ambiguous security form was accepted: %s", body)
		}
	}
}
