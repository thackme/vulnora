package assessment

import "testing"

func TestNonRuntimeAdvisoryRetained(t *testing.T) {
	p := testReport(t, t.TempDir(), "advisory.json", `{"target":"http://localhost/","status":"completed","security_level":"high","advisory_assessments":[{"id":"CVE-example","category":"php_other","version_status":"unknown","exposure_status":"not_assessed","reason":"Version unknown"}]}`)
	r, err := BuildUnifiedReport([]string{p}, "")
	if err != nil { t.Fatal(err) }
	if len(r.Confirmed) != 0 || len(r.Potential) != 0 { t.Fatalf("advisory promoted: %+v", r.Summary) }
	for _, e := range r.Observations {
		if e.Category == "PHP advisory CVE-example" && e.Classification == "advisory_review" && e.SecurityLevel == "high" { return }
	}
	t.Fatal("advisory evidence not retained")
}
