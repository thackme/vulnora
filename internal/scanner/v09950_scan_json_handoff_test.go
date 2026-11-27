package scanner

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/YOUR_USERNAME/php-assessment/internal/advisory"
	"github.com/YOUR_USERNAME/php-assessment/internal/assessment"
)

// The automatic scan, not the report renderer, must save published CVSS
// metadata and observed effect evidence into the source JSON.
func TestV09950AutomaticScanJSONCarriesPublishedCVSSIntoReport(t *testing.T) {
	db, err := advisory.Load("../../intelligence/php-advisories.json")
	if err != nil {
		t.Fatal(err)
	}
	id := db.Advisories[0].ID
	db.PublishedCVSS = map[string]advisory.CVSSRating{id: {
		Version: "3.1", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		Score: 9.8, Source: "https://nvd.nist.gov/vuln/detail/" + id,
	}}
	b, err := json.Marshal(db)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "advisories.json")
	if err = os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Powered-By", "PHP/8.2.12")
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html>authorized php fixture</html>"))
	}))
	defer srv.Close()
	report, err := Run(context.Background(), Config{Target: srv.URL + "/", Scope: "path", MaxPages: 1, MaxRequests: 3,
		RulesDir: t.TempDir(), WorkflowsDir: "../../workflows", AdvisoriesFile: path, DisableAutoProbes: true})
	if err != nil || report.Status != "completed" {
		t.Fatalf("scan: %v %+v", err, report.Errors)
	}
	seen := false
	for _, a := range report.AdvisoryAssessments {
		if a.ID != id {
			continue
		}
		seen = true
		if a.CVSS == nil || a.CVSS.Score != 9.8 || a.ExposureStatus != "potential" {
			t.Fatalf("scan advisory data lost: %+v", a)
		}
	}
	if !seen {
		t.Fatal("no curated advisory")
	}
	scanPath := filepath.Join(t.TempDir(), "scan.json")
	if err := WriteJSON(scanPath, report); err != nil {
		t.Fatal(err)
	}
	saved, err := os.ReadFile(scanPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(saved), `"cvss"`) || !strings.Contains(string(saved), `"vector"`) {
		t.Fatal("scan JSON omitted CVSS")
	}
	unified, err := assessment.BuildUnifiedReport([]string{scanPath}, "")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, m := range unified.Matrix() {
		if strings.Contains(m.Category, id) {
			found = true
			if m.CVSS == nil || m.CVSS.Score != 9.8 || !strings.HasPrefix(m.CVSS.RatingType, "advisory_reference_") || m.ExploitabilityAssessment != "Not established" {
				t.Fatalf("advisory rating misrepresented: %+v", m)
			}
		}
	}
	if !found {
		t.Fatal("no advisory report finding")
	}
}

func TestV09950ScanJSONOnlyAttestsExactBoundedProof(t *testing.T) {
	report := Report{Findings: []Finding{
		{Name: "Bounded command interpretation in explicitly authorized DVWA Low lab", URL: "http://127.0.0.1/dvwa/vulnerabilities/exec/", Status: "confirmed", Evidence: "Workflow matched: verified"},
		{Name: "Bounded command interpretation in explicitly authorized DVWA Low lab", URL: "http://127.0.0.1/dvwa/vulnerabilities/exec/", Status: "potential", Evidence: "Workflow matched: verified"},
		{Name: "Bounded command interpretation in explicitly authorized DVWA Low lab", URL: "http://127.0.0.1/dvwa/vulnerabilities/exec/", Status: "confirmed", Evidence: "Workflow matched: unverified"},
	}}
	populateFindingAssessmentMetadata(&report)
	if report.Findings[0].ExploitabilityStatus != "bounded_effect_verified" || report.Findings[0].VerifiedEffect == "" {
		t.Fatalf("bounded proof missing: %+v", report.Findings[0])
	}
	for _, f := range report.Findings[1:] {
		if f.VerifiedEffect != "" || f.ExploitabilityStatus != "" {
			t.Fatalf("unsupported proof promoted: %+v", f)
		}
	}
}
