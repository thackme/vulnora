package advisory

import (
	"testing"
	"time"
)

func TestV09949P374RejectedDiscoveredAdvisoriesNeverAssessed(t *testing.T) {
	db := Database{Discovered: []DiscoveredRecord{
		{ID: "CVE-2026-12345", Summary: "Rejected", Status: "REJECTED"},
		{ID: "CVE-2026-12346", Summary: "Rejected", Status: " Rejected "},
		{ID: "CVE-2026-12347", Summary: "Needs review", Status: "Analyzed"},
	}}
	snap := db.Snapshot(time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC))
	if snap.Rejected != 2 || snap.Discovered != 1 {
		t.Fatalf("unexpected counts: %+v", snap)
	}
	assessed := Evaluate(db, "8.5.12", "test")
	if len(assessed) != 1 || assessed[0].ID != "CVE-2026-12347" || assessed[0].ExposureStatus != "not_assessed" {
		t.Fatalf("rejected advisory included: %+v", assessed)
	}
}
