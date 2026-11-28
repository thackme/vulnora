package main

import (
	"encoding/json"
	"testing"
	"time"
)

func TestAutoDVWABrowserReservation(t *testing.T) {
	t.Setenv("TEST_BROWSER_DVWA_COOKIE", "PHPSESSID=labfixture; security=low")
	base := autoDVWAOptions{Target: "http://192.168.28.130/dvwa/", Scope: "path", CookieEnv: "TEST_BROWSER_DVWA_COOKIE", Active: true, Authorized: true, MaxRequests: 160, MaxActiveRequests: 32, Timeout: 5 * time.Second, BrowserXSS: true}
	p := selectAutomaticDVWA(base)
	if !p.Enabled || !p.BrowserXSS || p.ReservedRequests() != 25 {
		t.Fatalf("unexpected browser plan: %+v", p)
	}
	base.MaxActiveRequests = 27
	if selectAutomaticDVWA(base).Enabled {
		t.Fatal("browser proof should fail insufficient active budget")
	}
	base.MaxActiveRequests = 32
	base.Target = "http://example.com/dvwa/"
	if selectAutomaticDVWA(base).Eligible {
		t.Fatal("public browser target allowed")
	}
}
func TestDVWABrowserValidationFailClosed(t *testing.T) {
	const target = "http://192.168.28.130/dvwa/"
	r := dvwaBrowserResult{Target: target, Status: "completed", Assessment: "confirmed_browser_xss_execution", Authentication: "authenticated_verified", SecurityLevel: "low", SecurityVerifiedBefore: true, SecurityVerifiedAfter: true, Endpoint: target + "vulnerabilities/xss_r/", Parameter: "name", EvidenceOrigin: "automated_browser_playwright", BrowserRequests: 7, Requests: 7,
		Probes:   []dvwaBrowserProbe{{"baseline", true}, {"dom_a", true}, {"dom_b", true}, {"baseline_repeat", true}},
		Findings: []dvwaBrowserFinding{{Category: "Reflected XSS", Status: "confirmed_in_approved_lab", AffectedEndpoint: target + "vulnerabilities/xss_r/", Parameter: "name"}}}
	check := func(want bool) {
		t.Helper()
		b, e := json.Marshal(r)
		if e != nil {
			t.Fatal(e)
		}
		_, e = validateDVWABrowserEvidence(b, target, "low")
		if (e == nil) != want {
			t.Fatalf("validation want=%t err=%v", want, e)
		}
	}
	check(true)
	r.BrowserRequests = 9
	check(false)
	r.BrowserRequests = 8
	r.SecurityVerifiedAfter = false
	check(false)
	r.SecurityVerifiedAfter = true
	r.Probes[1].DOMMarkerMatched = false
	check(false)
	r.Probes[1].DOMMarkerMatched = true
	r.Target = "http://10.0.0.9/dvwa/"
	check(false)
	r.Target = target
	r.Assessment = "unrecognized"
	check(false)
}
