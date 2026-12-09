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

func TestV09950NVDPublishedCVSSMetadataRemainsReferenceOnly(t *testing.T) {
	seed, err := Load("../../intelligence/php-advisories.json")
	if err != nil {
		t.Fatal(err)
	}
	seed.LastSuccessfulRefresh = ""
	seed.Discovered = nil
	b, err := json.Marshal(seed)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "db.json")
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"totalResults":1,"startIndex":0,"resultsPerPage":1,"vulnerabilities":[{"cve":{"id":"CVE-2025-98765","published":"2025-01-01T00:00:00.000","lastModified":"2025-12-02T00:00:00.000","vulnStatus":"Analyzed","descriptions":[{"lang":"en","value":"Bounded synthetic metadata"}],"metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"version":"3.1","vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H","baseScore":9.8}}]}}}]}`))
	}))
	defer server.Close()
	db, changed, err := refresh(context.Background(), path, path, true, time.Now().UTC(), server.Client(), server.URL)
	if err != nil || !changed || len(db.Discovered) != 1 {
		t.Fatalf("refresh: %v %v %+v", changed, err, db.Discovered)
	}
	a := db.Discovered[0]
	if a.CVSS == nil || a.CVSS.Score != 9.8 || a.CVSS.Version != "3.1" || a.CVSS.Source != "https://nvd.nist.gov/vuln/detail/CVE-2025-98765" {
		t.Fatalf("NVD scoring lost: %+v", a.CVSS)
	}
	assessments := Evaluate(db, "8.2.12", "header")
	last := assessments[len(assessments)-1]
	if last.ExposureStatus != "not_assessed" || last.CVSS == nil || last.CVSS.Score != 9.8 {
		t.Fatalf("NVD metadata wrongly promoted: %+v", last)
	}
}

func TestV09950PublishedRatingOverlayPreservesCuratedApplicability(t *testing.T) {
	db, err := Load("../../intelligence/php-advisories.json")
	if err != nil {
		t.Fatal(err)
	}
	id := db.Advisories[0].ID
	originalFixed := db.Advisories[0].FixedVersions
	db.PublishedCVSS = map[string]CVSSRating{id: {Version: "3.1", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", Score: 9.8, Source: "https://nvd.nist.gov/vuln/detail/" + id}}
	a := Evaluate(db, "8.2.12", "header")
	found := false
	for _, v := range a {
		if v.ID == id {
			found = true
			if v.CVSS == nil || v.CVSS.Score != 9.8 {
				t.Fatalf("overlay not carried: %+v", v)
			}
		}
	}
	if !found || len(originalFixed) != len(db.Advisories[0].FixedVersions) {
		t.Fatal("curated rules modified")
	}
}
