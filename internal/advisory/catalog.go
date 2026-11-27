package advisory

import (
	"strings"
	"time"
)

// CatalogSnapshot records the local data actually used, not a completeness claim.
type CatalogSnapshot struct {
	Curated               int    `json:"curated_count"`
	Discovered            int    `json:"discovered_count"`
	Rejected              int    `json:"rejected_count"`
	CuratedUpdatedAt      string `json:"curated_updated_at"`
	LastSuccessfulRefresh string `json:"last_successful_refresh,omitempty"`
	Freshness             string `json:"freshness"`
	EvaluatedAt           string `json:"evaluated_at"`
}

func (db Database) Snapshot(now time.Time) CatalogSnapshot {
	s := CatalogSnapshot{Curated: len(db.Advisories), CuratedUpdatedAt: db.UpdatedAt, LastSuccessfulRefresh: db.LastSuccessfulRefresh, EvaluatedAt: now.UTC().Format(time.RFC3339), Freshness: "unknown"}
	for _, a := range db.Discovered {
		if !isRejectedStatus(a.Status) {
			s.Discovered++
		} else {
			s.Rejected++
		}
	}
	if last, err := time.Parse(time.RFC3339, db.LastSuccessfulRefresh); err == nil && !last.After(now) {
		s.Freshness = "stale"
		if now.Sub(last) < 24*time.Hour {
			s.Freshness = "recent"
		}
	}
	return s
}

// NVD status values can differ by case. Rejected records are retained as
// historical metadata but never treated as actionable discovered advisories.
func isRejectedStatus(status string) bool {
	return strings.EqualFold(strings.TrimSpace(status), "rejected")
}
