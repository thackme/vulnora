package scanner

import (
	"context"
	"github.com/thackme/vulnora/internal/workflow"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestSemanticConsolidationPreservesStrongestEvidence(t *testing.T) {
	f := []Finding{
		{RuleID: "legacy", VulnerabilityID: "php.configuration_exposure", Status: "potential", URL: "https://localhost/phpinfo.php", Evidence: "PHP Version header"},
		{RuleID: "yaml", VulnerabilityID: "php.configuration_exposure", Status: "potential", URL: "https://localhost/phpinfo.php", Evidence: "phpinfo signature", EvidenceRecords: []workflow.EvidenceRecord{{Operation: "php.info_page_detect", Observation: "condition satisfied"}}},
		{RuleID: "verified", VulnerabilityID: "php.configuration_exposure", Status: "confirmed", URL: "https://localhost/phpinfo.php", Evidence: "confirmed response", EvidenceRecords: []workflow.EvidenceRecord{{Operation: "response.compare", Observation: "condition satisfied"}}},
	}
	out := consolidateFindings(f)
	if len(out) != 1 || out[0].Status != "confirmed" || len(out[0].DetectedBy) != 3 || len(out[0].EvidenceRecords) != 2 {
		t.Fatalf("bad consolidation: %+v", out)
	}
	for _, text := range []string{"PHP Version header", "phpinfo signature", "confirmed response"} {
		if !strings.Contains(out[0].Evidence, text) {
			t.Fatalf("missing evidence %q in %s", text, out[0].Evidence)
		}
	}
}
func TestConsolidationCapsMergedEvidence(t *testing.T) {
	// The same weak-cookie finding can be observed on many crawled pages. Once
	// the per-page URL is dropped from the evidence the observations dedupe to
	// one; distinct observations beyond a small cap are summarized, not spelled
	// out forever.
	in := []Finding{}
	for i := 0; i < 12; i++ {
		in = append(in, Finding{
			RuleID: "session-cookie-flags", VulnerabilityID: "php.session_cookie_flags",
			Status: "confirmed", URL: "https://localhost/", Parameter: "PHPSESSID",
			Evidence: strings.Repeat("x", i+1), // 12 distinct evidence strings
		})
	}
	out := consolidateFindings(in)
	if len(out) != 1 {
		t.Fatalf("cookie findings did not consolidate: %d", len(out))
	}
	pieces := strings.Count(out[0].Evidence, "additional evidence:")
	if pieces > maxEvidencePieces-1 {
		t.Fatalf("evidence not capped: %d joiners in %q", pieces, out[0].Evidence)
	}
	if !strings.Contains(out[0].Evidence, "more similar observation(s) omitted") {
		t.Fatalf("overflow not summarized: %q", out[0].Evidence)
	}
}
func TestIdenticalCookieEvidenceDeduplicatesToOne(t *testing.T) {
	// Identical cookie evidence seen across pages must collapse to a single
	// entry with no "additional evidence" tail.
	same := `Set-Cookie for session-like cookie "PHPSESSID" lacks: HttpOnly. Cookie value not recorded.`
	out := consolidateFindings([]Finding{
		{RuleID: "session-cookie-flags", VulnerabilityID: "php.session_cookie_flags", Status: "confirmed", URL: "https://localhost/", Parameter: "PHPSESSID", Evidence: same},
		{RuleID: "session-cookie-flags", VulnerabilityID: "php.session_cookie_flags", Status: "confirmed", URL: "https://localhost/", Parameter: "PHPSESSID", Evidence: same},
		{RuleID: "session-cookie-flags", VulnerabilityID: "php.session_cookie_flags", Status: "confirmed", URL: "https://localhost/", Parameter: "PHPSESSID", Evidence: same},
	})
	if len(out) != 1 || out[0].Evidence != same {
		t.Fatalf("identical cookie evidence not deduplicated: %+v", out)
	}
}
func TestPotentialNeverGrantsCapabilityViaDedup(t *testing.T) {
	out := consolidateFindings([]Finding{
		{RuleID: "confirmed", VulnerabilityID: "x.y", Status: "confirmed", URL: "http://localhost/test", Evidence: "proof"},
		{RuleID: "potential", VulnerabilityID: "x.y", Status: "potential", URL: "http://localhost/test", Provides: []string{"arbitrary_file_read"}},
	})
	if len(out) != 1 || len(out[0].Provides) != 0 {
		t.Fatalf("potential capability leaked: %+v", out)
	}
}
func TestPHPInfoSemanticMergeWithRealWorkflow(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/phpinfo.php" {
			w.Write([]byte("<html><title>phpinfo()</title><h1>PHP Version 8.5.12</h1><p>Configuration</p></html>"))
			return
		}
		w.Write([]byte("<html><a href='/about.php'>about</a></html>"))
	}))
	defer srv.Close()
	root := filepath.Join("..", "..")
	report, err := Run(context.Background(), Config{Target: srv.URL + "/", RulesDir: filepath.Join(root, "checks"), WorkflowsDir: filepath.Join(root, "examples", "analysis"), MaxPages: 2})
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, f := range report.Findings {
		if findingKey(f) == "php.configuration_exposure|GET|"+strings.ToLower(srv.URL)+"/phpinfo.php|" {
			count++
			if len(f.DetectedBy) != 2 {
				t.Fatalf("missing detector provenance: %+v", f)
			}
			if f.Status != "potential" {
				t.Fatalf("expected potential, got %+v", f)
			}
		}
	}
	if count != 1 {
		t.Fatalf("expected single consolidated exposure; got %d: %+v", count, report.Findings)
	}
}
func TestPHPInfoSecurePageNotReported(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/phpinfo.php" {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte("<html>homepage</html>"))
	}))
	defer srv.Close()
	root := filepath.Join("..", "..")
	report, err := Run(context.Background(), Config{Target: srv.URL + "/", RulesDir: filepath.Join(root, "checks"), WorkflowsDir: filepath.Join(root, "examples", "analysis"), MaxPages: 2})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range report.Findings {
		if strings.Contains(f.URL, "phpinfo.php") {
			t.Fatalf("unexpected exposure: %+v", f)
		}
	}
}
