package main

import (
	"os"
	"testing"
	"time"
)

func TestSelectAutomaticDVWA(t *testing.T) {
	t.Setenv("VULNORA_TEST_DVWA_COOKIE", "PHPSESSID=testonly; security=low")
	base := autoDVWAOptions{
		Target: "http://192.168.28.130/dvwa/", Scope: "path", CookieEnv: "VULNORA_TEST_DVWA_COOKIE",
		Active: true, Authorized: true, MaxRequests: 160, MaxActiveRequests: 32, Timeout: 5 * time.Second,
	}
	if p := selectAutomaticDVWA(base); !p.Eligible || !p.Enabled || p.Security != "low" {
		t.Fatalf("approved DVWA selection: %+v", p)
	}
	base.Target = "http://192.168.28.130/dvwa2/"
	if p := selectAutomaticDVWA(base); p.Enabled || p.Eligible {
		t.Fatalf("non-DVWA target selected: %+v", p)
	}
	base.Target = "http://192.168.28.130/dvwa/"
	base.MaxActiveRequests = 20
	if p := selectAutomaticDVWA(base); p.Enabled || !p.Eligible {
		t.Fatalf("unbudgeted verifier selected: %+v", p)
	}
	base.MaxActiveRequests = 32
	base.WorkflowIDs = "generic-sql-get"
	if p := selectAutomaticDVWA(base); p.Enabled {
		t.Fatal("targeted replay should not add automatic DVWA checks")
	}
	base.WorkflowIDs = ""
	base.Target = "http://example.com/dvwa/"
	if p := selectAutomaticDVWA(base); p.Enabled {
		t.Fatal("public target selected")
	}
	os.Setenv("VULNORA_TEST_DVWA_COOKIE", "PHPSESSID=testonly; security=high")
	base.Target = "http://192.168.28.130/dvwa/"
	if p := selectAutomaticDVWA(base); !p.Enabled || p.Security != "high" {
		t.Fatalf("high mode selection: %+v", p)
	}
}

func TestDVWASecurityCookieValidation(t *testing.T) {
	for _, raw := range []string{"", "PHPSESSID=a", "security=low", "PHPSESSID=a; security=impossible", "PHPSESSID=a; PHPSESSID=b; security=low"} {
		if _, ok := parseDVWASecurityCookie(raw); ok {
			t.Fatalf("accepted invalid session cookie %q", raw)
		}
	}
}
