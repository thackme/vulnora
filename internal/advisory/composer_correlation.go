package advisory

import "strings"

// CorrelateComposerReviews labels comparisons of supplied metadata, not live installations.
func CorrelateComposerReviews(rows []ComponentReview, lockProvided, installedProvided bool) {
	for i := range rows {
		row := &rows[i]
		row.Correlation = "single_inventory"
		if !lockProvided || !installedProvided {
			continue
		}
		row.Correlation = "missing_counterpart"
		for _, other := range rows {
			if other.Component != row.Component || other.InventoryKind == row.InventoryKind {
				continue
			}
			a, b := strings.TrimPrefix(row.Version, "v"), strings.TrimPrefix(other.Version, "v")
			if !composerExactVersion.MatchString(a) || !composerExactVersion.MatchString(b) {
				if row.Correlation != "version_conflict" {
					row.Correlation = "unknown_version"
				}
			} else if a != b {
				row.Correlation = "version_conflict"
			} else if row.Correlation == "missing_counterpart" {
				row.Correlation = "matching_versions"
			}
		}
	}
}
