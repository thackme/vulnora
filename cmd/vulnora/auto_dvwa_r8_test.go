package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/thackme/vulnora/internal/scanner"
)

func TestAutomaticDVWAR8FindingFromBoundedLowCookie(t *testing.T) {
	n := 900
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/dvwa/security.php" {
			fmt.Fprint(w, `<a href="logout.php">logout</a><em>Username:</em> admin <em>Security Level:</em> low`)
			return
		}
		if r.URL.Path != "/dvwa/vulnerabilities/weak_id/" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		if r.Method == "POST" {
			n++
			http.SetCookie(w, &http.Cookie{Name: "dvwaSession", Value: fmt.Sprint(n)})
		}
		fmt.Fprint(w, `<h1>Vulnerability: Weak Session IDs</h1><form method="post"><input type="submit"></form>`)
	}))
	defer srv.Close()
	t.Setenv("VULNORA_R8_ADAPTER_COOKIE", "PHPSESSID=fixture; security=low")
	report := scanner.Report{Target: srv.URL + "/dvwa/", Status: "completed"}
	plan := autoDVWAPlan{Enabled: true, Security: "low", R8WeakID: true}
	runAutomaticDVWAR8WeakID(context.Background(), &report, plan, "VULNORA_R8_ADAPTER_COOKIE", 2*time.Second)
	if len(report.Findings) != 1 || report.Findings[0].Status != "confirmed" || report.Findings[0].RuleID != "dvwa-automatic-r8-weak-session" || report.Stats.RequestsTotal != 6 || report.Stats.WorkflowHTTPGets != 3 || report.Stats.ActiveRequests != 6 {
		t.Fatalf("unexpected R8 result %+v %+v", report.Findings, report.Stats)
	}
	if len(report.ParameterAssessments) != 1 || report.ParameterAssessments[0].Outcome != "predictable_demo_cookie_sequence_verified" {
		t.Fatalf("missing control %+v", report.ParameterAssessments)
	}
}
func TestAutomaticDVWAR8ReservationFitsPrivateLabCap(t *testing.T) {
	plan := autoDVWAPlan{Security: "low", R8WeakID: true}
	if got := plan.ReservedRequests(); got != 24 {
		t.Fatalf("R8 reservation %d", got)
	}
	plan.R8WeakID = false
	if got := plan.ReservedRequests(); got != 25 {
		t.Fatalf("normal reservation %d", got)
	}
	plan.BrowserXSS = true
	if got := plan.ReservedRequests(); got != 25 {
		t.Fatalf("browser-only reservation %d", got)
	}
    plan.R8WeakID = true
    if got := plan.ReservedRequests(); got != 31 {
        t.Fatalf("combined browser and R8 reservation %d",got)
    }
}

func TestSelectAutomaticDVWAR8OnlyBudgetedLowWithoutBrowser(t *testing.T) {
	t.Setenv("VULNORA_R8_PLAN_COOKIE", "PHPSESSID=testonly; security=low")
	o := autoDVWAOptions{Target: "http://192.168.28.130/dvwa/", Scope: "path", CookieEnv: "VULNORA_R8_PLAN_COOKIE", Active: true, Authorized: true, MaxRequests: 160, MaxActiveRequests: 32, Timeout: 5 * time.Second}
	p := selectAutomaticDVWA(o)
	if !p.Enabled || !p.R8WeakID || p.ReservedRequests() != 24 {
		t.Fatalf("Low plan not reserved: %+v", p)
	}
	o.BrowserXSS = true
	p = selectAutomaticDVWA(o)
	if !p.Enabled || p.R8WeakID || p.ReservedRequests() != 25 {
		t.Fatalf("32-request browser budget violated: %+v", p)
	}
    o.MaxActiveRequests = 80
    p = selectAutomaticDVWA(o)
    if !p.Enabled || !p.R8WeakID || !p.BrowserXSS || p.ReservedRequests() != 31 {
        t.Fatalf("combined DVWA browser and R8 plan skipped: %+v",p)
    }
    // Enforce a 20-request ordinary scan reserve even when active budget fits.
    o.MaxRequests = 50
    p = selectAutomaticDVWA(o)
    if !p.Enabled || p.R8WeakID || p.ReservedRequests() != 25 {
        t.Fatalf("combined plan exceeded shared HTTP budget: %+v",p)
    }
    o.MaxRequests = 160
    // 37 active can still run browser only; 38 admits both.
    o.MaxActiveRequests = 37
    p = selectAutomaticDVWA(o)
    if !p.Enabled || p.R8WeakID {
        t.Fatalf("combined DVWA admitted insufficient active budget: %+v",p)
    }
    o.MaxActiveRequests = 38
    p = selectAutomaticDVWA(o)
    if !p.Enabled || !p.R8WeakID || p.ReservedRequests()!=31 {
        t.Fatalf("combined DVWA rejected exactly sufficient active budget: %+v",p)
    }
	o.BrowserXSS = false
	o.MaxActiveRequests = 30
	if selectAutomaticDVWA(o).Enabled {
		t.Fatal("insufficient budget accepted")
	}
}
