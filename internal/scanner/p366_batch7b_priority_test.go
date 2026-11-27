package scanner

import (
	"net/url"
	"testing"
)

func TestP366Batch7BSelectionUsesEvidenceNotDVWAPaths(t *testing.T) {
	inputs := map[string]map[string]bool{
		"http://example.test/app/customer?key=1": {"key": true},
		"http://example.test/app/lookup?label=1": {"label": true},
		"http://example.test/app/view?file=1":    {"file": true},
	}
	preferred := map[string]bool{}
	for _, raw := range []string{"http://example.test/app/customer?key=1", "http://example.test/app/lookup?label=1"} {
		u, _ := url.Parse(raw)
		n := "key"
		if u.Path == "/app/lookup" {
			n = "label"
		}
		preferred[u.Scheme+"://"+u.Host+u.Path+"|"+n] = true
	}
	assessments := []ParameterAssessment{
		{Workflow: "generic-sql-get", Method: "GET", URL: "http://example.test/app/customer?key=1", Parameter: "key", Outcome: "observed"},
		{Workflow: "generic-sql-get", Method: "GET", URL: "http://example.test/app/lookup?label=1", Parameter: "label", Outcome: "not_observed"},
	}
	got := prioritizeIndependentReflection(orderedReflectionCandidates(inputs, preferred), assessments, preferred)
	if len(got) != 3 || got[0].name != "label" || got[1].name != "key" || got[2].name != "file" {
		t.Fatalf("independent input was not prioritized, got %#v", got)
	}
}
