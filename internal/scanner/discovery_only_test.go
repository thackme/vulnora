package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Discovery-only mode must crawl and record the attack surface (endpoints,
// technologies, cookies) while producing NO findings — no detection modules,
// no phpinfo check, no cookie-flag assessment.
func TestDiscoveryOnlyMapsSurfaceWithoutAssessment(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Powered-By", "PHP/8.2.12")
		// A session-like cookie missing HttpOnly/Secure/SameSite would normally
		// trigger a cookie-flag finding; discovery-only must not assess it.
		w.Header().Set("Set-Cookie", "PHPSESSID=abc123; Path=/")
		if r.URL.Path == "/phpinfo.php" {
			w.Write([]byte("<html>phpinfo() PHP Version 8.2.12</html>"))
			return
		}
		w.Write([]byte(`<html><a href="/phpinfo.php">info</a><a href="/page.php?id=1">p</a></html>`))
	}))
	defer srv.Close()

	report, err := Run(context.Background(), Config{Target: srv.URL + "/", DiscoveryOnly: true, MaxPages: 5})
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Findings) != 0 {
		t.Fatalf("discovery-only produced %d findings, want 0: %+v", len(report.Findings), report.Findings)
	}
	if len(report.Endpoints) == 0 {
		t.Fatal("discovery-only recorded no endpoints")
	}
	if len(report.Technologies) == 0 {
		t.Fatal("discovery-only recorded no technologies")
	}
	var found bool
	for _, c := range report.CookiesObserved {
		if c.Name == "PHPSESSID" {
			found = true
			if c.HTTPOnly || c.Secure || c.SameSite {
				t.Errorf("cookie attributes misreported: %+v", c)
			}
			if !c.SessionLike {
				t.Errorf("PHPSESSID should be flagged session-like")
			}
		}
	}
	if !found {
		t.Fatal("PHPSESSID not recorded in cookie observations")
	}
}

// A normal (non-discovery) scan of the same surface still assesses: it should
// produce at least one finding, confirming discovery-only is what suppresses it.
func TestNonDiscoveryScanStillAssessesSameSurface(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Set-Cookie", "PHPSESSID=abc123; Path=/")
		w.Write([]byte(`<html><a href="/a.php">a</a></html>`))
	}))
	defer srv.Close()

	report, err := Run(context.Background(), Config{Target: srv.URL + "/", RulesDir: t.TempDir(), MaxPages: 3})
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Findings) == 0 {
		t.Fatal("expected the normal scan to assess the missing cookie attributes")
	}
}
