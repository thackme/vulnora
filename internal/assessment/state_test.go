package assessment

import "testing"

func TestGrantsOnlyVerifiedCapabilities(t *testing.T) {
	state := New()
	c := Capability{Name: "controlled_file_read", SourceWorkflow: "fi-canary", SourceURL: "http://example.test/fi/", Parameter: "page", EvidenceOperations: []string{"response.compare", "verify.canary"}}
	if state.Grant(c, "potential") || state.Has(c.Name) {
		t.Fatal("potential finding granted capability")
	}
	c.EvidenceOperations = []string{"response.header_contains"}
	if state.Grant(c, "confirmed") {
		t.Fatal("unverified observation granted capability")
	}
	c.EvidenceOperations = []string{"verify.canary"}
	if !state.Grant(c, "confirmed") || !state.Has(c.Name) {
		t.Fatal("confirmed verification not granted")
	}
	if state.Grant(c, "confirmed") {
		t.Fatal("duplicate grant")
	}
	if len(state.Missing("another_capability")) != 1 || len(state.Missing(c.Name)) != 0 {
		t.Fatal("missing capabilities incorrect")
	}
	if len(state.Capabilities()) != 1 {
		t.Fatal("wrong capability count")
	}
}
