package assessment

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testReport(t *testing.T, dir, name, data string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	return p
}
func TestV0961NormalizedCommandOutcome(t *testing.T) {
	d := t.TempDir()
	p := testReport(t, d, "renamed.json", `{"target":"http://127.0.0.1:8080/","status":"completed","assessment_results":[{"source_kind":"parameter_assessment","source_id":"php-controlled-command-secure","resource_url":"http://127.0.0.1:8080/command-secure.php","outcome":"not_observed","reason":"controls matched"}]}`)
	r, err := BuildUnifiedReport([]string{p}, "")
	if err != nil || len(r.NegativeControls) != 1 || r.NegativeControls[0].Evidence != "controls matched" {
		t.Fatalf("missing normalized outcome: %+v, %v", r, err)
	}
}
func TestUnifiedSeparatesEvidence(t *testing.T) {
	d := t.TempDir()
	low := testReport(t, d, "low.json", `{"target":"http://127.0.0.1/dvwa/","status":"completed","security_level":"low","authentication":"authenticated_verified","assessment":"confirmed_lab_boolean_sqli","findings":[{"category":"SQL injection","status":"confirmed_in_approved_lab","affected_endpoint":"http://127.0.0.1/dvwa/vulnerabilities/sqli/","severity":"unrated","evidence":"two boolean predicates","exploitability":"bounded_boolean_query_influence_demonstrated"}]}`)
	high := testReport(t, d, "high.json", `{"target":"http://127.0.0.1/dvwa/","status":"completed","security_level":"high","assessment":"not_demonstrated","reason":"controls failed","findings":[]}`)
	fixture := testReport(t, d, "fixture.json", `{"target":"http://127.0.0.1:8080/","status":"completed","findings":[{"vulnerability_id":"php.technology_disclosure","status":"potential","name":"PHP disclosure"},{"vulnerability_id":"php.loose_comparison_bypass","status":"confirmed","name":"Loose comparison bypass"}]}`)
	r, err := BuildUnifiedReport([]string{low, high, fixture}, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Confirmed) != 2 || len(r.Potential) != 1 || len(r.NegativeControls) != 1 || len(r.Sources) != 3 {
		t.Fatalf("unexpected counts: %+v", r.Summary)
	}
	if r.Confirmed[0].EvidenceOrigin != "automated_vulnora_report" || r.Confirmed[0].Exploitability != "bounded_boolean_query_influence_demonstrated" {
		t.Fatalf("missing provenance: %+v", r.Confirmed[0])
	}
}
func TestUnifiedRejectsInvalidOrUnfinished(t *testing.T) {
	d := t.TempDir()
	bad := testReport(t, d, "bad.json", `{"target":"ok","status":"failed"}`)
	if _, err := BuildUnifiedReport([]string{bad}, ""); err == nil {
		t.Fatal("expected status error")
	}
	good := testReport(t, d, "good.json", `{"target":"ok","status":"completed"}`)
	if _, err := BuildUnifiedReport([]string{good, good}, ""); err == nil {
		t.Fatal("expected duplicate rejection")
	}
	if _, err := BuildUnifiedReport(nil, ""); err == nil {
		t.Fatal("expected empty input rejection")
	}
}
func TestManualEvidenceNeverCountsAsAutomated(t *testing.T) {
	d := t.TempDir()
	src := testReport(t, d, "src.json", `{"target":"http://127.0.0.1/dvwa/","status":"completed","findings":[]}`)
	manual := testReport(t, d, "manual.json", `{"category":"Reflected XSS","endpoint":"http://127.0.0.1/dvwa/vulnerabilities/xss_r/","security_level":"low","browser_marker":"SAFE_MARKER","observed_value":"SAFE_MARKER","evidence_reference":"screenshots/low.png","operator_verified":true}`)
	r, err := BuildUnifiedReport([]string{src}, manual)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.ManualEvidence) != 1 || len(r.Confirmed) != 0 || r.ManualEvidence[0].EvidenceOrigin != "operator_manual_not_automated" {
		t.Fatalf("manual evidence incorrectly escalated: %+v", r.Summary)
	}
	if strings.Contains(r.ManualEvidence[0].Evidence, "SAFE_MARKER") {
		t.Fatal("marker leaked to generated text")
	}
}

func TestUnifiedDeduplicatesPotentialAndKeepsSources(t *testing.T) {
	d := t.TempDir()
	a := testReport(t, d, "command-vulnerable-v086.json", `{"target":"http://127.0.0.1:8080/","status":"completed","findings":[{"vulnerability_id":"php.technology_disclosure","name":"PHP technology disclosure","status":"potential","url":"http://127.0.0.1:8080/"},{"vulnerability_id":"php.controlled_command_injection","name":"Controlled command interpretation","status":"confirmed","url":"http://127.0.0.1:8080/command-vulnerable.php","description":"Fixed marker"}]}`)
	b := testReport(t, d, "command-secure-v086.json", `{"target":"http://127.0.0.1:8080/","status":"completed","findings":[{"vulnerability_id":"php.technology_disclosure","name":"PHP technology disclosure","status":"potential","url":"http://127.0.0.1:8080/"}]}`)
	r, err := BuildUnifiedReport([]string{a, b}, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Potential) != 1 || r.Potential[0].EvidenceCount != 2 || len(r.Potential[0].SourceFiles) != 2 {
		t.Fatalf("wrong dedup: %+v", r.Potential)
	}
	if len(r.NegativeControls) != 0 || len(r.Observations) != 1 || r.Observations[0].Classification != "inconclusive" {
		t.Fatalf("legacy fixture must remain inconclusive: %+v", r.Summary)
	}
	if r.Confirmed[0].Exploitability == "" {
		t.Fatal("missing bounded impact")
	}
}
func TestUnifiedFICanaryNegativeControl(t *testing.T) {
	d := t.TempDir()
	a := testReport(t, d, "dvwa-fi-high-v086.json", `{"target":"http://127.0.0.1/dvwa/vulnerabilities/fi/?page=include.php","status":"completed","auth_status":"cookie-supplied-unverified","parameter_assessments":[{"workflow":"fi-canary","method":"GET","url":"http://127.0.0.1/dvwa/vulnerabilities/fi/?page=include.php","parameter":"page","outcome":"not_observed"}]}`)
	r, err := BuildUnifiedReport([]string{a}, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(r.NegativeControls) != 1 || len(r.Observations) != 0 || r.NegativeControls[0].Parameter != "page" {
		t.Fatalf("wrong FI neg: %+v", r)
	}
}

func TestUnifiedExplicitValidationOutcomes(t *testing.T) {
	d := t.TempDir()
	a := testReport(t, d, "renamed.json", `{"target":"http://127.0.0.1:8080/","status":"completed","parameter_assessments":[{"workflow":"php-controlled-command-secure","method":"GET","url":"http://127.0.0.1:8080/command-secure.php","parameter":"input","outcome":"not_observed","reason":"controls matched"},{"workflow":"generic-path-traversal","method":"GET","url":"http://127.0.0.1:8080/fi/","parameter":"page","outcome":"inconclusive","reason":"canary prerequisite missing"}]}`)
	r, err := BuildUnifiedReport([]string{a}, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(r.NegativeControls) != 1 || r.NegativeControls[0].Category != "Controlled command injection" || r.NegativeControls[0].Evidence != "controls matched" || len(r.Observations) != 1 || r.Observations[0].Category != "Controlled path traversal" || r.Observations[0].Classification != "inconclusive" {
		t.Fatalf("unexpected outcomes: %+v", r)
	}
}

func TestBrowserXSSReportProvenanceAndFailClosed(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "browser-xss-low.json")
	body := `{"target":"http://192.168.189.128/dvwa/","status":"completed","authentication":"authenticated_verified","security_level":"low","security_verified_before":true,"security_verified_after":true,"assessment":"confirmed_browser_xss_execution","evidence_origin":"automated_browser_playwright","probes":[{"name":"baseline","http_status":200,"dom_marker_matched":true,"dom_marker_observed":false},{"name":"dom_a","http_status":200,"dom_marker_matched":true,"dom_marker_observed":true},{"name":"dom_b","http_status":200,"dom_marker_matched":true,"dom_marker_observed":true},{"name":"baseline_repeat","http_status":200,"dom_marker_matched":true,"dom_marker_observed":false}],"endpoint":"http://192.168.189.128/dvwa/vulnerabilities/xss_r/","parameter":"name","findings":[{"category":"Reflected XSS","status":"confirmed_in_approved_lab","affected_endpoint":"http://192.168.189.128/dvwa/vulnerabilities/xss_r/","parameter":"name","evidence":"two browser DOM markers"}]}`
	if err := os.WriteFile(src, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	result, err := BuildUnifiedReport([]string{src}, "")
	if err != nil || len(result.Confirmed) != 1 {
		t.Fatalf("browser positive not aggregated: %+v %v", result, err)
	}
	if result.Confirmed[0].EvidenceOrigin != "source_reported_playwright_browser_automation" {
		t.Fatalf("wrong provenance: %+v", result.Confirmed[0])
	}
	body = strings.Replace(body, `"security_verified_after":true`, `"security_verified_after":false`, 1)
	if err = os.WriteFile(src, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = BuildUnifiedReport([]string{src}, ""); err == nil {
		t.Fatal("unverified security incorrectly accepted")
	}
}
