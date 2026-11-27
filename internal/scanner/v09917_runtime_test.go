package scanner

import (
	"strings"
	"testing"
)

func TestV09917RuntimePolicy(t *testing.T) {
	got := runtimeReviews([]RuntimeSetting{
		{Name: "memory_limit", Status: "observed", LocalValue: "-1"},
		{Name: "cgi.force_redirect", Status: "observed", LocalValue: "off"},
	})
	if len(got) != 4 || got[0].Status != "observed" || !strings.Contains(got[0].Evidence, "unlimited") || !strings.Contains(got[3].Evidence, "disabled") { t.Fatalf("unexpected reviews: %+v", got) }
	if got[1].Status != "not_assessed" || got[2].Status != "not_assessed" { t.Fatal("missing disclosures treated as assessed") }
	got = runtimeReviews([]RuntimeSetting{{Name: "memory_limit", Status: "inconclusive", LocalValue: "-1"}})
	if got[0].Status != "inconclusive" || strings.Contains(got[0].Evidence, "unlimited") { t.Fatal("ambiguous value treated as established") }
}
