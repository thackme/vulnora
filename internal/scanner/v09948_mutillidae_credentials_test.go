package scanner

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// Unique sentinels prevent benign workflow descriptions (such as
// r8-session-fixture.php) from looking like credential or cookie leaks.
const (
	mutTestPassword = "VULNORA_MUT_CREDENTIAL_SENTINEL_93dc6f"
	mutTestCookie   = "VULNORA_MUT_COOKIE_SENTINEL_45bf0a"
)

func mutCredentialFixture(t *testing.T) (*httptest.Server, *int) {
	t.Helper()
	count := new(int)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*count++
		switch {
		case r.URL.Path == "/mutillidae/" || r.URL.Path == "/mutillidae/index.php" && r.URL.Query().Get("page") == "phpinfo.php":
			fmt.Fprint(w, "<html>home</html>")
		case r.URL.Query().Get("page") == "login.php" && r.Method == "GET":
			fmt.Fprint(w, `<form method="POST" action="index.php?page=login.php"><input type="text" name="username"><input type="password" name="password"><input type="submit" name="login-php-submit-button" value="Login"></form>`)
		case r.URL.Query().Get("page") == "login.php" && r.Method == "POST":
			r.ParseForm()
			if r.Form.Get("username") == "allowed" && r.Form.Get("password") == mutTestPassword {
				http.SetCookie(w, &http.Cookie{Name: "PHPSESSID", Value: mutTestCookie, Path: "/mutillidae/", HttpOnly: true})
			}
			w.Header().Set("Location", "/mutillidae/index.php?page=upload-file.php")
			w.WriteHeader(http.StatusFound)
		case r.URL.Query().Get("page") == "upload-file.php":
			cookie, err := r.Cookie("PHPSESSID")
			if err != nil || cookie.Value != mutTestCookie {
				w.Header().Set("Location", "/mutillidae/index.php?page=login.php")
				w.WriteHeader(http.StatusFound)
				return
			}
			fmt.Fprint(w, `<span>Security Level: 0 (Hosed)</span><form method="POST" enctype="multipart/form-data" action="index.php?page=upload-file.php"><input type="file" name="filename"><input type="submit" name="upload-file-php-submit-button"></form>`)
		default:
			fmt.Fprint(w, "<html>other</html>")
		}
	}))
	return server, count
}

func TestMutillidaeCredentialLoginSessionEstablished(t *testing.T) {
	t.Setenv("VULNORA_R8_LIFECYCLE_APPROVED", "YES") // Test with R8 skip reasons present.
	server, count := mutCredentialFixture(t)
	defer server.Close()
	t.Setenv("VULNORA_TEST_MUT_USER", "allowed")
	t.Setenv("VULNORA_TEST_MUT_PASSWORD", mutTestPassword)
	report, err := Run(context.Background(), Config{Target: server.URL + "/mutillidae/", Scope: "path", RulesDir: "../../checks", WorkflowsDir: "../../workflows", Timeout: 3 * time.Second, MaxPages: 1, MaxRequests: 40, Active: true, AuthorizeLab: true, DisableAutoProbes: true, MutillidaeUserEnv: "VULNORA_TEST_MUT_USER", MutillidaePasswordEnv: "VULNORA_TEST_MUT_PASSWORD"})
	if err != nil {
		t.Fatal(err)
	}
	if report.AuthStatus != "authenticated_verified_with_credentials" {
		t.Fatalf("status %s", report.AuthStatus)
	}
	if report.Stats.RequestsTotal < 4 || report.Stats.RequestsTotal != *count {
		t.Fatalf("requests: report %d server %d", report.Stats.RequestsTotal, *count)
	}
	if strings.Contains(fmt.Sprint(report), mutTestPassword) || strings.Contains(fmt.Sprint(report), mutTestCookie) {
		t.Fatal("secret appeared in report")
	}
	verifiedSessionOutcome := false
	for _, outcome := range report.WorkflowOutcomes {
		if outcome.ID == "r8-session-access-evidence" && outcome.Outcome == "applicability_observed" {
			verifiedSessionOutcome = true
		}
	}
	if !verifiedSessionOutcome {
		t.Fatal("R8 session-evidence workflow did not consume verified credential login")
	}
	// The upload operator is never approved just because credentials are valid.
	for _, outcome := range report.WorkflowOutcomes {
		if outcome.ID == "r3-mutillidae-upload-bounded" && outcome.Outcome != "not_assessed" {
			t.Fatalf("R3 not fail closed: %+v", outcome)
		}
	}
}
func TestMutillidaeCredentialLoginFailsClosed(t *testing.T) {
	server, _ := mutCredentialFixture(t)
	defer server.Close()
	t.Setenv("VULNORA_TEST_MUT_USER", "allowed")
	t.Setenv("VULNORA_TEST_MUT_PASSWORD", "wrong")
	cfg := Config{Target: server.URL + "/mutillidae/", Scope: "path", RulesDir: "../../checks", WorkflowsDir: "../../workflows", Timeout: 3 * time.Second, MaxPages: 1, MaxRequests: 40, Active: true, AuthorizeLab: true, MutillidaeUserEnv: "VULNORA_TEST_MUT_USER", MutillidaePasswordEnv: "VULNORA_TEST_MUT_PASSWORD"}
	_, err := Run(context.Background(), cfg)
	if err == nil || strings.Contains(err.Error(), "wrong") {
		t.Fatalf("expected safe failure: %v", err)
	}
	cfg.AuthorizeLab = false
	_, err = Run(context.Background(), cfg)
	if err == nil {
		t.Fatal("missing authorization accepted")
	}
	cfg.AuthorizeLab = true
	cfg.MaxRequests = 3
	_, err = Run(context.Background(), cfg)
	if err == nil {
		t.Fatal("insufficient request budget accepted")
	}
	cfg.MaxRequests = 40
	cfg.Cookie = "PHPSESSID=leak"
	_, err = Run(context.Background(), cfg)
	if err == nil {
		t.Fatal("cookie and credential login combined")
	}
	os.Unsetenv("VULNORA_TEST_MUT_PASSWORD")
}

func TestMutillidaeCredentialLoginOverHTTPS(t *testing.T) {
 server:=httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
  switch {
  case r.URL.Query().Get("page")=="upload-file.php":
   if c,err:=r.Cookie("PHPSESSID");err==nil&&c.Value=="session-safe" {
    fmt.Fprint(w,`<span>Security Level: 0</span><form method="POST" enctype="multipart/form-data"><input type="file" name="filename"></form>`)
   } else {
    w.Header().Set("Location","/mutillidae/index.php?page=login.php")
    w.WriteHeader(http.StatusFound)
   }
  case r.URL.Query().Get("page")=="login.php" && r.Method=="GET":
   fmt.Fprint(w,`<form method="POST" action="index.php?page=login.php"><input type="text" name="username"><input type="password" name="password"></form>`)
  case r.URL.Query().Get("page")=="login.php" && r.Method=="POST":
   if err:=r.ParseForm();err!=nil||r.Form.Get("username")!="allowed"||r.Form.Get("password")!="secret-for-test" {
    w.WriteHeader(http.StatusForbidden);return
   }
   http.SetCookie(w,&http.Cookie{Name:"PHPSESSID",Value:"session-safe",Path:"/mutillidae/",Secure:true,HttpOnly:true})
   w.Header().Set("Location","/mutillidae/index.php?page=upload-file.php")
   w.WriteHeader(http.StatusFound)
  default:
   http.NotFound(w,r)
  }
 }))
 defer server.Close()
 cookie,diagnostic,err:=mutillidaeCredentialLogin(context.Background(),server.URL+"/mutillidae/",server.Client(),"allowed","secret-for-test","")
 if err!=nil {t.Fatal(err)}
 if !strings.Contains(cookie,"PHPSESSID=session-safe")||diagnostic==nil||diagnostic.Status!="observed" {
  t.Fatalf("missing verified TLS session (diagnostic=%+v)",diagnostic)
 }
 if strings.Contains(cookie,"secret-for-test"){t.Fatal("password exposed")}
}
