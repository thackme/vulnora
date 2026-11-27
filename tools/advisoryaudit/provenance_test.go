package main

import (
	"github.com/YOUR_USERNAME/php-assessment/internal/advisory"
	"testing"
)

func TestUpstreamSourceBoundaries(t *testing.T) {
	db, err := advisory.Load("../../intelligence/php-advisories.json")
	if err != nil {
		t.Fatal(err)
	}
	reviews, err := reviewUpstreamReleases(db)
	if err != nil {
		t.Fatal(err)
	}
	if len(reviews) != 3 {
		t.Fatalf("expected 3 reviewed CVEs, got %d", len(reviews))
	}
	for _, r := range reviews {
		if len(r.Sources) < 2 || r.VendorBackports != "unverified" || r.CVEExploitability != "not_established" || r.RuntimeExposure != "not_established" {
			t.Fatalf("unsafe review: %+v", r)
		}
	}
}
func TestUpstreamMismatchFailsClosed(t *testing.T) {
	db, err := advisory.Load("../../intelligence/php-advisories.json")
	if err != nil {
		t.Fatal(err)
	}
	for i := range db.Advisories {
		if db.Advisories[i].ID == "CVE-2026-129481" {
			db.Advisories[i].FixedVersions["8.3"] = "8.3.36"
		}
	}
	if _, err = reviewUpstreamReleases(db); err == nil {
		t.Fatal("accepted erroneous upstream fix")
	}
}
func TestMissingOrExtraReviewFailsClosed(t *testing.T) {
	db, err := advisory.Load("../../intelligence/php-advisories.json")
	if err != nil {
		t.Fatal(err)
	}
	db.Advisories = db.Advisories[:len(db.Advisories)-1]
	if _, err = reviewUpstreamReleases(db); err == nil {
		t.Fatal("accepted unreviewed catalog")
	}
}
