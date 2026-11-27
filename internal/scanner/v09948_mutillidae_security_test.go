package scanner

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func mutSecurityFixture(t *testing.T, failedTransition bool) (*httptest.Server, *int) {
	t.Helper()
	level := new(int)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/mutillidae/":
			fmt.Fprint(w, "home")
		case r.URL.Query().Get("page") == "login.php" && r.Method == "GET":
			fmt.Fprint(w, `<form method="POST" action="index.php?page=login.php"><input name="username"><input type="password" name="password"><input type="submit" name="login-php-submit-button"></form>`)
		case r.URL.Query().Get("page") == "login.php" && r.Method == "POST":
			r.ParseForm()
			if r.Form.Get("username") == "allowed" && r.Form.Get("password") == mutTestPassword {
				http.SetCookie(w, &http.Cookie{Name: "PHPSESSID", Value: mutTestCookie, Path: "/mutillidae/"})
			}
			w.Header().Set("Location", "/mutillidae/index.php?page=upload-file.php")
			w.WriteHeader(302)
		case r.URL.Query().Get("do") == "toggle-security":
			if _, e := r.Cookie("PHPSESSID"); e != nil {
				w.WriteHeader(403)
				return
			}
			if !failedTransition {
				if *level == 0 {
					*level = 1
				} else if *level == 1 {
					*level = 5
				} else {
					*level = 0
				}
			}
			w.Header().Set("Location", "index.php?page=home.php")
			w.WriteHeader(302)
		case r.URL.Query().Get("page") == "upload-file.php":
			if _, e := r.Cookie("PHPSESSID"); e != nil {
				w.Header().Set("Location", "index.php?page=login.php")
				w.WriteHeader(302)
				return
			}
			fmt.Fprintf(w, `<span>Security Level: %d</span><form method="POST" enctype="multipart/form-data" action="index.php?page=upload-file.php"><input name="filename" type="file"><input name="upload-file-php-submit-button" type="submit"></form>`, *level)
		default:
			fmt.Fprint(w, "home")
		}
	}))
	return server, level
}
func TestMutillidaeSecurityLevel5ToggleVerified(t *testing.T) {
	t.Setenv("VULNORA_R8_LIFECYCLE_APPROVED", "YES") // Test with R8 skip reasons present.
	srv, level := mutSecurityFixture(t, false)
	defer srv.Close()
	t.Setenv("MUT12_USER", "allowed")
	t.Setenv("MUT12_PASS", mutTestPassword)
	report, err := Run(context.Background(), Config{Target: srv.URL + "/mutillidae/", Scope: "path", RulesDir: "../../checks", WorkflowsDir: "../../workflows", Timeout: time.Second, MaxPages: 1, MaxRequests: 40, Active: true, AuthorizeLab: true, DisableAutoProbes: true, MutillidaeUserEnv: "MUT12_USER", MutillidaePasswordEnv: "MUT12_PASS", MutillidaeSecurityLevel: "5"})
	if err != nil {
		t.Fatal(err)
	}
	if *level != 5 || report.MutillidaeSecurity == nil || report.MutillidaeSecurity.OriginalLevel != "0" || report.MutillidaeSecurity.VerifiedLevel != "5" || report.MutillidaeSecurity.Toggles != 2 || report.MutillidaeSecurity.Status != "verified" {
		t.Fatalf("unexpected verified security status: %+v level=%d", report.MutillidaeSecurity, *level)
	}
	if report.Stats.PrerequisitePosts != 2 || report.Stats.ActiveRequests < 2 {
		t.Fatalf("security toggles not accounted for: %+v", report.Stats)
	}
	if report.AuthStatus != "authenticated_verified_with_credentials" {
		t.Fatal(report.AuthStatus)
	}
	if strings.Contains(fmt.Sprint(report), mutTestPassword) || strings.Contains(fmt.Sprint(report), mutTestCookie) {
		t.Fatal("secrets leaked")
	}
}
func TestMutillidaeSecurityToggleFailsClosed(t *testing.T) {
	srv, level := mutSecurityFixture(t, true)
	defer srv.Close()
	t.Setenv("MUT12_USER", "allowed")
	t.Setenv("MUT12_PASS", mutTestPassword)
	cfg := Config{Target: srv.URL + "/mutillidae/", Scope: "path", RulesDir: "../../checks", WorkflowsDir: "../../workflows", Timeout: time.Second, MaxPages: 1, MaxRequests: 40, Active: true, AuthorizeLab: true, DisableAutoProbes: true, MutillidaeUserEnv: "MUT12_USER", MutillidaePasswordEnv: "MUT12_PASS", MutillidaeSecurityLevel: "5"}
	if _, err := Run(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "transition") {
		t.Fatalf("expected transition failure: %v", err)
	}
	if *level != 0 {
		t.Fatalf("level changed unexpectedly: %d", *level)
	}
	cfg.MutillidaeSecurityLevel = "2"
	if _, err := Run(context.Background(), cfg); err == nil {
		t.Fatal("unsupported level allowed")
	}
	cfg.MutillidaeSecurityLevel = "5"
	cfg.MaxRequests = 7
	if _, err := Run(context.Background(), cfg); err == nil {
		t.Fatal("insufficient budget accepted")
	}
	cfg.MaxRequests = 40
	cfg.Active = false
	if _, err := Run(context.Background(), cfg); err == nil {
		t.Fatal("missing active approval accepted")
	}
}
