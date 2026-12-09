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

func TestRefreshPreservesCuratedAndCaches(t *testing.T) {
	path := filepath.Join(t.TempDir(), "advisories.json")
	seed, err := Load("../../intelligence/php-advisories.json")
	if err != nil {
		t.Fatal(err)
	}
	seed.LastSuccessfulRefresh = ""
	seed.Discovered = nil
	original, err := json.Marshal(seed)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	requests := 0
	broken := false
	older := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if broken {
			w.WriteHeader(503)
			return
		}
		if older {
			w.Write([]byte(`{"totalResults":1,"startIndex":0,"resultsPerPage":1,"vulnerabilities":[{"cve":{"id":"CVE-2025-99999","published":"2025-11-01T00:00:00.000","lastModified":"2025-11-01T00:00:00.000","vulnStatus":"Analyzed","descriptions":[{"lang":"en","value":"Old test advisory"}]}}]}`))
			return
		}
		if r.URL.Query().Get("virtualMatchString") != "cpe:2.3:a:php:php" {
			t.Error("missing PHP scope")
		}
		w.Write([]byte(`{"totalResults":1,"startIndex":0,"resultsPerPage":1,"vulnerabilities":[{"cve":{"id":"CVE-2025-99999","published":"2025-12-01T00:00:00.000","lastModified":"2025-12-01T00:00:00.000","vulnStatus":"Analyzed","descriptions":[{"lang":"en","value":"Synthetic test advisory"}]}}]}`))
	}))
	defer server.Close()
	now := time.Now().UTC()
	db, changed, err := refresh(context.Background(), path, path, false, now, server.Client(), server.URL)
	if err != nil || !changed || len(db.Advisories) != len(seed.Advisories) || len(db.Discovered) != 1 {
		t.Fatalf("refresh: %+v %v", db, err)
	}
	assessments := Evaluate(db, "8.2.12", "test")
	if assessments[len(assessments)-1].ExposureStatus != "not_assessed" {
		t.Fatal("discovery promoted to finding")
	}
	if _, changed, err = refresh(context.Background(), path, path, false, now, server.Client(), server.URL); err != nil || changed || requests != 1 {
		t.Fatal("cache failed")
	}
	before, _ := os.ReadFile(path)
	broken = true
	if _, _, err = refresh(context.Background(), path, path, true, now, server.Client(), server.URL); err == nil {
		t.Fatal("expected HTTP failure")
	}
	after, _ := os.ReadFile(path)
	if string(before) != string(after) || !json.Valid(after) {
		t.Fatal("failed refresh modified database")
	}
	broken = false
	older = true
	if _, _, err = refresh(context.Background(), path, path, true, now, server.Client(), server.URL); err == nil {
		t.Fatal("accepted older record")
	}
	after, _ = os.ReadFile(path)
	if string(before) != string(after) {
		t.Fatal("older record modified database")
	}
}

// A read-only installed catalog (e.g. Program Files) must still refresh by
// writing the refreshed database to a separate per-user overlay path, leaving
// the installed baseline untouched.
func TestRefreshWritesToSeparateOverlayWhenSourceReadOnly(t *testing.T) {
	installDir := filepath.Join(t.TempDir(), "install", "intelligence")
	if err := os.MkdirAll(installDir, 0o755); err != nil {
		t.Fatal(err)
	}
	readPath := filepath.Join(installDir, "php-advisories.json")
	seed, err := Load("../../intelligence/php-advisories.json")
	if err != nil {
		t.Fatal(err)
	}
	seed.LastSuccessfulRefresh = ""
	seed.Discovered = nil
	original, err := json.Marshal(seed)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(readPath, original, 0o444); err != nil {
		t.Fatal(err)
	}
	// Overlay lands in a distinct, not-yet-existing directory that the refresh
	// must create.
	writePath := filepath.Join(t.TempDir(), "overlay", "intelligence", "php-advisories.json")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"totalResults":1,"startIndex":0,"resultsPerPage":1,"vulnerabilities":[{"cve":{"id":"CVE-2025-99999","published":"2025-12-01T00:00:00.000","lastModified":"2025-12-01T00:00:00.000","vulnStatus":"Analyzed","descriptions":[{"lang":"en","value":"Synthetic test advisory"}]}}]}`))
	}))
	defer server.Close()
	now := time.Now().UTC()
	db, changed, err := refresh(context.Background(), readPath, writePath, false, now, server.Client(), server.URL)
	if err != nil || !changed || len(db.Discovered) != 1 {
		t.Fatalf("refresh to overlay: %+v %v", db, err)
	}
	// Baseline unchanged.
	after, _ := os.ReadFile(readPath)
	if string(after) != string(original) {
		t.Fatal("read-only baseline was modified")
	}
	// Overlay written and loadable, carrying the refreshed record.
	overlayDB, err := Load(writePath)
	if err != nil {
		t.Fatalf("overlay not written/loadable: %v", err)
	}
	if len(overlayDB.Discovered) != 1 || overlayDB.Discovered[0].ID != "CVE-2025-99999" {
		t.Fatalf("overlay missing refreshed record: %+v", overlayDB.Discovered)
	}
}
