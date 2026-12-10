package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/thackme/vulnora/internal/advisory"
	"github.com/thackme/vulnora/internal/assessment"
)

func TestCVE20244577NeedsAffectedVersionAndWindowsSignal(t *testing.T) {
	affected := []advisory.Assessment{{ID: cve20244577ID, VersionStatus: "upstream_affected_range"}}
	win := map[string]Response{"a": {URL: "http://lab/", StatusCode: 200, Header: http.Header{"Server": {"Apache/2.4.58 (Win64) PHP/8.2.12"}}}}
	linux := map[string]Response{"a": {URL: "http://lab/", StatusCode: 200, Header: http.Header{"Server": {"Apache/2.4.58 (Debian)"}}}}
	observed := VersionEvidence{Status: "observed", Version: "8.2.12"}

	if got := phpCGIArgumentInjectionFindings("http://lab/", observed, affected, nil, linux); len(got) != 0 {
		t.Fatalf("no Windows signal must not produce a CVE finding: %+v", got)
	}
	if got := phpCGIArgumentInjectionFindings("http://lab/", VersionEvidence{Status: "not_assessed"}, affected, nil, win); len(got) != 0 {
		t.Fatalf("unknown version must not produce a CVE finding: %+v", got)
	}
	fixed := []advisory.Assessment{{ID: cve20244577ID, VersionStatus: "upstream_fixed_range"}}
	if got := phpCGIArgumentInjectionFindings("http://lab/", VersionEvidence{Status: "observed", Version: "8.2.20"}, fixed, nil, win); len(got) != 0 {
		t.Fatalf("fixed version must not produce a CVE finding: %+v", got)
	}
	got := phpCGIArgumentInjectionFindings("http://lab/", observed, affected, []RuntimeEvidence{{SAPI: "cgi/fastcgi"}}, win)
	if len(got) != 1 {
		t.Fatalf("expected one finding, got %+v", got)
	}
	f := got[0]
	if f.Status != "potential" || f.Severity != "critical" || f.ExploitabilityStatus != notConfirmedStatus || f.VerifiedEffect != "" {
		t.Fatalf("finding must be detection-only: %+v", f)
	}
	if f.CVSS == nil || f.CVSS.Score != 9.8 || f.VulnerabilityID != cve20244577VulnID {
		t.Fatalf("metadata missing: %+v", f)
	}
	if !strings.Contains(f.Evidence, "Live exploitation not attempted") || !strings.Contains(f.Description, "does not attempt or confirm live exploitation") {
		t.Fatalf("honesty statement missing: %+v", f)
	}
	if strings.Contains(f.Evidence, "Apache/2.4.58") {
		t.Fatal("raw banner copied into evidence")
	}
	// End-of-life branches have no upstream fix and are treated as affected.
	if got := phpCGIArgumentInjectionFindings("http://lab/", VersionEvidence{Status: "observed", Version: "7.4.33"}, nil, nil, win); len(got) != 1 {
		t.Fatalf("EOL PHP on Windows should be reported: %+v", got)
	}
}

func TestPHPUnitVersionRange(t *testing.T) {
	cases := map[string][2]bool{
		"4.8.27": {true, true}, "4.8.28": {false, true}, "5.6.2": {true, true},
		"5.6.3": {false, true}, "6.0.0": {false, true}, "dev-master": {false, false},
	}
	for v, want := range cases {
		a, k := phpunitAffected(v)
		if a != want[0] || k != want[1] {
			t.Fatalf("%s: got affected=%v known=%v", v, a, k)
		}
	}
	for _, body := range []string{
		`[{"name":"phpunit/phpunit","version":"5.6.2"}]`,
		`{"packages":[{"name":"phpunit/phpunit","version":"v5.6.2"}]}`,
		`{"packages":[],"packages-dev":[{"name":"phpunit/phpunit","version":"5.6.2"}]}`,
	} {
		if v, ok := phpunitVersionFromManifest(body); !ok || v != "5.6.2" {
			t.Fatalf("manifest %s parsed as %q %v", body, v, ok)
		}
	}
}

func TestCVE20179841Findings(t *testing.T) {
	manifest := func(v string) map[string]Response {
		return map[string]Response{"m": {URL: "http://lab/vendor/composer/installed.json", StatusCode: 200, Body: `{"packages":[{"name":"phpunit/phpunit","version":"` + v + `"}]}`}}
	}
	got := phpunitEvalStdinFindings(manifest("4.8.27"))
	if len(got) != 1 || got[0].Status != "potential" || got[0].Severity != "critical" || got[0].ExploitabilityStatus != notConfirmedStatus || got[0].VulnerabilityID != cve20179841VulnID {
		t.Fatalf("affected PHPUnit should be a detection-only critical potential: %+v", got)
	}
	if !strings.Contains(got[0].Evidence, "eval-stdin.php itself was not requested") {
		t.Fatalf("evidence must say the script was not requested: %s", got[0].Evidence)
	}
	got = phpunitEvalStdinFindings(manifest("9.6.0"))
	if len(got) != 1 || got[0].Severity != "low" || got[0].VulnerabilityID == cve20179841VulnID {
		t.Fatalf("fixed PHPUnit must not be reported as the CVE: %+v", got)
	}
	if got := phpunitEvalStdinFindings(map[string]Response{"m": {URL: "http://lab/vendor/composer/installed.json", StatusCode: 404, Body: `[{"name":"phpunit/phpunit","version":"4.0.0"}]`}}); len(got) != 0 {
		t.Fatalf("404 manifest must be ignored: %+v", got)
	}
	crawled := map[string]Response{"e": {URL: "http://lab/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", StatusCode: 200}}
	got = phpunitEvalStdinFindings(crawled)
	if len(got) != 1 || got[0].Status != "potential" || !strings.Contains(got[0].Evidence, "fixed releases also ship eval-stdin.php") {
		t.Fatalf("crawled path without version must stay potential with caveat: %+v", got)
	}
}

// Default scans send no extra requests; the opt-in manifest check sends only
// plain GETs for the two static Composer files and never touches eval-stdin.php.
func TestComponentManifestsOptInAndNoEvalStdinRequest(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Method+" "+r.URL.Path)
		mu.Unlock()
		if r.ContentLength > 0 {
			t.Errorf("request body sent to %s", r.URL.Path)
		}
		switch r.URL.Path {
		case "/vendor/composer/installed.json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"packages":[{"name":"phpunit/phpunit","version":"5.6.2"}]}`))
		case "/composer.lock":
			http.NotFound(w, r)
		default:
			w.Header().Set("Server", "Apache/2.4.58 (Win64)")
			w.Header().Set("X-Powered-By", "PHP/8.2.12")
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<html>authorized fixture</html>"))
		}
	}))
	defer srv.Close()
	base := Config{Target: srv.URL + "/", Scope: "path", MaxPages: 1, RulesDir: t.TempDir(), WorkflowsDir: t.TempDir(),
		AdvisoriesFile: filepath.Join("..", "..", "intelligence", "php-advisories.json"), DisableAutoProbes: true}

	report, err := Run(context.Background(), base)
	if err != nil {
		t.Fatal(err)
	}
	if len(seen) != 1 {
		t.Fatalf("default scan must not fetch manifests: %v", seen)
	}
	has := func(r Report, id string) *Finding {
		for i := range r.Findings {
			if r.Findings[i].VulnerabilityID == id {
				return &r.Findings[i]
			}
		}
		return nil
	}
	if f := has(report, cve20244577VulnID); f == nil || f.Status != "potential" {
		t.Fatalf("expected CVE-2024-4577 detection from version + Windows header: %+v", report.Findings)
	}
	if has(report, cve20179841VulnID) != nil {
		t.Fatal("PHPUnit finding without evidence")
	}

	seen = nil
	cfg := base
	cfg.ComponentManifests = true
	report, err = Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range seen {
		if !strings.HasPrefix(s, "GET ") || strings.Contains(s, "eval-stdin") {
			t.Fatalf("unexpected request %s", s)
		}
	}
	if f := has(report, cve20179841VulnID); f == nil || f.Status != "potential" || f.Severity != "critical" {
		t.Fatalf("expected CVE-2017-9841 detection from manifest: %+v", report.Findings)
	}

	cfg.DiscoveryOnly = true
	report, err = Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if has(report, cve20244577VulnID) != nil || has(report, cve20179841VulnID) != nil {
		t.Fatal("discovery-only scans must produce no CVE findings")
	}
}

// The report must carry severity, CWE/OWASP and published CVSS for both CVEs
// while stating that exploitation was not established.
func TestCVEDetectionReportSections(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/vendor/composer/installed.json" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`[{"name":"phpunit/phpunit","version":"4.8.27"}]`))
			return
		}
		w.Header().Set("Server", "Microsoft-IIS/10.0")
		w.Header().Set("X-Powered-By", "PHP/8.3.7")
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html>authorized fixture</html>"))
	}))
	defer srv.Close()
	report, err := Run(context.Background(), Config{Target: srv.URL + "/", Scope: "path", MaxPages: 1, RulesDir: t.TempDir(), WorkflowsDir: t.TempDir(),
		AdvisoriesFile: filepath.Join("..", "..", "intelligence", "php-advisories.json"), DisableAutoProbes: true, ComponentManifests: true})
	if err != nil {
		t.Fatal(err)
	}
	scanPath := filepath.Join(t.TempDir(), "scan.json")
	if err := WriteJSON(scanPath, report); err != nil {
		t.Fatal(err)
	}
	unified, err := assessment.BuildUnifiedReport([]string{scanPath}, "")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"CVE-2024-4577 PHP-CGI argument injection exposure": "CWE-78",
		"CVE-2017-9841 PHPUnit eval-stdin.php exposure":     "CWE-94",
		"PHP-CGI advisory CVE-2024-4577":                    "CWE-78",
	}
	for prefix, cwe := range want {
		found := false
		for _, m := range unified.Matrix() {
			if !strings.HasPrefix(m.Category, prefix) {
				continue
			}
			found = true
			if m.Group != "potential" || m.CWE != cwe || m.OWASP != "A05:2025 Injection" {
				t.Fatalf("%s: wrong group/taxonomy: %+v", prefix, m)
			}
			if m.CVSS == nil || m.CVSS.Score != 9.8 {
				t.Fatalf("%s: published CVSS missing: %+v", prefix, m)
			}
			if m.ExploitabilityAssessment != "Not established" {
				t.Fatalf("%s: exploitability must not be established: %+v", prefix, m)
			}
		}
		if !found {
			t.Fatalf("no report row for %s", prefix)
		}
	}
	md := unified.Markdown()
	if strings.Contains(strings.ToLower(md), "cve-2024-4577 confirmed") || !strings.Contains(md, "CVE-2017-9841") {
		t.Fatal("markdown report misrepresents the CVE detections")
	}
}
