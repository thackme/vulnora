package advisory

import (
	"testing"
	"time"
)

func TestV09915CatalogSnapshot(t *testing.T) {
	now := time.Date(2026,11,22,12,0,0,0,time.UTC)
	db := Database{LastSuccessfulRefresh:now.Add(-time.Hour).Format(time.RFC3339), Advisories:[]Record{{ID:"example"}}}
	if s:=db.Snapshot(now); s.Freshness!="recent" || s.Curated!=1 {t.Fatalf("unexpected snapshot: %+v",s)}
	db.LastSuccessfulRefresh=now.Add(-24*time.Hour).Format(time.RFC3339)
	if db.Snapshot(now).Freshness!="stale" {t.Fatal("stale refresh not recognized")}
	db.LastSuccessfulRefresh=now.Add(time.Hour).Format(time.RFC3339)
	if db.Snapshot(now).Freshness!="unknown" {t.Fatal("future timestamp accepted")}
}
