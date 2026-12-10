package advisory

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// An overlay written by an older release must pick up newly shipped curated
// advisories while keeping its own NVD discoveries and refresh time.
func TestSyncCuratedOverlayAddsNewCuratedRecords(t *testing.T) {
	shippedPath := "../../intelligence/php-advisories.json"
	shipped, err := Load(shippedPath)
	if err != nil {
		t.Fatal(err)
	}
	old := shipped
	old.UpdatedAt = "2026-11-27"
	old.Advisories = nil
	for _, a := range shipped.Advisories {
		if a.ID != "CVE-2024-4577" {
			old.Advisories = append(old.Advisories, a)
		}
	}
	delete(old.PublishedCVSS, "CVE-2024-4577")
	old.LastSuccessfulRefresh = "2026-12-09T10:00:00Z"
	overlay := filepath.Join(t.TempDir(), "php-advisories.json")
	b, _ := json.Marshal(old)
	if err = os.WriteFile(overlay, b, 0o600); err != nil {
		t.Fatal(err)
	}
	changed, err := SyncCuratedOverlay(overlay, shippedPath)
	if err != nil || !changed {
		t.Fatalf("expected sync, changed=%v err=%v", changed, err)
	}
	got, err := Load(overlay)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range got.Advisories {
		found = found || a.ID == "CVE-2024-4577"
	}
	if !found || got.UpdatedAt != shipped.UpdatedAt {
		t.Fatalf("curated record not merged: %+v", got.Advisories)
	}
	if got.LastSuccessfulRefresh != old.LastSuccessfulRefresh || len(got.Discovered) != len(old.Discovered) {
		t.Fatal("overlay NVD data must be kept")
	}
	if _, ok := got.PublishedCVSS["CVE-2024-4577"]; !ok {
		t.Fatal("published CVSS for new curated record missing")
	}
	// Second run is a no-op.
	if changed, err = SyncCuratedOverlay(overlay, shippedPath); err != nil || changed {
		t.Fatalf("expected no-op, changed=%v err=%v", changed, err)
	}
}
