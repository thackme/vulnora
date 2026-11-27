package advisory

import "testing"

func TestP389SessionShutdownCVEVersionBoundaries(t *testing.T) {
	db, err := Load("../../intelligence/php-advisories.json")
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct{ version, wantStatus, wantExposure string }{
		{"8.2.34", "unknown", "not_assessed"},
		{"8.2.35", "unknown", "not_assessed"},
		{"8.3.36", "upstream_affected_range", "potential"},
		{"8.3.37", "upstream_fixed_range", "not_demonstrated"},
		{"8.4.27", "upstream_affected_range", "potential"},
		{"8.4.28", "upstream_fixed_range", "not_demonstrated"},
		{"8.5.4", "upstream_affected_range", "potential"},
		{"8.5.12", "upstream_affected_range", "potential"},
		{"8.5.13", "upstream_fixed_range", "not_demonstrated"},
	}
	for _, tt := range tests {
		t.Run(tt.version, func(t *testing.T) {
			var followup *Assessment
			for _, a := range Evaluate(db, tt.version, "operator supplied exact version") {
				if a.ID == "CVE-2026-129481" {
					copy := a
					followup = &copy
				}
				if a.ExposureStatus == "confirmed" || a.Confidence == "high" {
					t.Fatalf("unproven exploitability promotion: %+v", a)
				}
			}
			if followup == nil {
				t.Fatal("missing follow-up advisory")
			}
			if followup.VersionStatus != tt.wantStatus || followup.ExposureStatus != tt.wantExposure {
				t.Fatalf("got %s/%s want %s/%s", followup.VersionStatus, followup.ExposureStatus, tt.wantStatus, tt.wantExposure)
			}
			if followup.ExposureStatus == "potential" && len(followup.ConditionsUnverified) < 3 {
				t.Fatalf("lost prerequisite review: %+v", followup)
			}
		})
	}
}
