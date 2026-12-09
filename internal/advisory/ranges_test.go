package advisory

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

const rangedNVD = `{"totalResults":1,"startIndex":0,"resultsPerPage":1,"vulnerabilities":[{"cve":{"id":"CVE-2025-88888","published":"2025-12-01T00:00:00.000","lastModified":"2025-12-01T00:00:00.000","vulnStatus":"Analyzed","descriptions":[{"lang":"en","value":"Synthetic ranged advisory"}],
"configurations":[{"nodes":[{"cpeMatch":[
 {"vulnerable":true,"criteria":"cpe:2.3:a:php:php:*:*:*:*:*:*:*:*","versionStartIncluding":"8.3.0","versionEndExcluding":"8.3.20"},
 {"vulnerable":true,"criteria":"cpe:2.3:a:php:php:8.1.5:*:*:*:*:*:*:*"},
 {"vulnerable":true,"criteria":"cpe:2.3:a:php:php:*:*:*:*:*:*:*:*","versionStartIncluding":"5.0.0"},
 {"vulnerable":true,"criteria":"cpe:2.3:a:php:php:*:*:*:*:*:*:*:*","versionEndExcluding":"not-a-version"},
 {"vulnerable":false,"criteria":"cpe:2.3:o:debian:debian_linux:12.0:*:*:*:*:*:*:*"}
]}]}]}}]}`

func TestRefreshRecordsNVDRangesAndEvaluatesThem(t *testing.T) {
	path := filepath.Join(t.TempDir(), "advisories.json")
	seed, err := Load("../../intelligence/php-advisories.json")
	if err != nil {
		t.Fatal(err)
	}
	seed.LastSuccessfulRefresh, seed.Discovered = "", nil
	b, _ := json.Marshal(seed)
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte(rangedNVD)) }))
	defer srv.Close()
	db, changed, err := refresh(context.Background(), path, path, true, time.Now().UTC(), srv.Client(), srv.URL)
	if err != nil || !changed || len(db.Discovered) != 1 {
		t.Fatalf("refresh: %v %+v", err, db.Discovered)
	}
	// Open-ended (>= 5.0.0 only) and malformed ranges are dropped.
	if got := db.Discovered[0].AffectedRanges; len(got) != 2 {
		t.Fatalf("want 2 usable ranges, got %+v", got)
	}
	last := func(v string) Assessment { a := Evaluate(db, v, "test"); return a[len(a)-1] }
	cases := map[string]string{
		"8.3.10": "upstream_affected_range",
		"8.3.20": "outside_nvd_affected_range",
		"8.1.5":  "upstream_affected_range",
		"8.2.1":  "outside_nvd_affected_range",
		"":       "unknown",
	}
	for v, want := range cases {
		if got := last(v); got.VersionStatus != want {
			t.Errorf("version %q: got %s (%s), want %s", v, got.VersionStatus, got.Reason, want)
		}
	}
	if a := last("8.3.10"); a.ExposureStatus != "potential" || len(a.ConditionsUnverified) == 0 {
		t.Fatalf("range match must stay potential with unverified conditions: %+v", a)
	}
}

func TestR2SignalClassesGeneralizeNewCVEs(t *testing.T) {
	cases := map[string]int{
		"A use-after-free in session shutdown lets stale request state leak to the next request": 2,
		"Multipart parsing with session.upload_progress enabled corrupts memory":                    1,
		"On Windows, php-cgi argument injection via Best-Fit character mapping":                     1,
		"Incorrect output escaping in a date helper":                                                0,
	}
	for desc, want := range cases {
		if got := R2SignalClasses(desc); len(got) != want {
			t.Errorf("%q: got %v, want %d classes", desc, got, want)
		}
	}
	db := Database{Discovered: []DiscoveredRecord{{ID: "CVE-2026-00001", Summary: "out-of-memory cleanup corruption in request startup", Status: "Analyzed",
		AffectedRanges: []VersionRange{{StartIncluding: "8.3.0", EndExcluding: "8.3.40"}}}}}
	a := Evaluate(db, "8.3.6", "test")[0]
	if a.Category != "php_advisory_review" || len(a.R2Signals) != 1 || a.VersionStatus != "upstream_affected_range" {
		t.Fatalf("unexpected %+v", a)
	}
}
