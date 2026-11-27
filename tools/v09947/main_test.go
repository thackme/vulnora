package main

import "testing"

func TestFollowUpRanges(t *testing.T) {
	v := versions{Schema: 1, Versions: []version{{"cgi", "8.2.36", "source", "proof"}, {"fpm", "8.3.37", "source", "proof"}, {"cli", "8.5.12", "source", "proof"}}}
	r, e := checkVersions(v)
	if e != nil || len(r) != 3 {
		t.Fatalf("records: %v %v", len(r), e)
	}
	affected := 0
	for _, x := range r {
		if x.Classification == "upstream_affected_range" {
			affected++
		}
	}
	if affected != 2 {
		t.Fatalf("expected 2 follow-up at-risk record got %d", affected)
	}
}
func TestDependencyReplay(t *testing.T) {
	c := chainInput{Schema: 1, Authorized: true, RequestBudget: 3, Steps: []chainStep{{"consumer", "cap", "", "observed", 1}, {"producer", "", "cap", "not_observed", 1}}}
	r, n, e := reviewChain(c)
	if e != nil || n != 1 || r[1].Status != "skipped_dependency" {
		t.Fatalf("dependency: %+v %d %v", r, n, e)
	}
}
func TestCycleRejected(t *testing.T) {
	c := chainInput{Schema: 1, Authorized: true, RequestBudget: 3, Steps: []chainStep{{"a", "y", "x", "observed", 1}, {"b", "x", "y", "observed", 1}}}
	if _, _, e := reviewChain(c); e == nil {
		t.Fatal("accepted cycle")
	}
}
func TestUnapprovedRejected(t *testing.T) {
	c := chainInput{Schema: 1, Authorized: false, RequestBudget: 3, Steps: []chainStep{{"a", "", "x", "observed", 1}, {"b", "x", "", "observed", 1}}}
	if _, _, e := reviewChain(c); e == nil {
		t.Fatal("accepted unauthorized replay")
	}
}
func TestBudgetBlocked(t *testing.T) {
	c := chainInput{Schema: 1, Authorized: true, RequestBudget: 1, Steps: []chainStep{{"a", "", "x", "observed", 1}, {"b", "x", "", "observed", 1}}}
	r, n, e := reviewChain(c)
	if e != nil || n != 1 || r[1].Status != "blocked_budget" {
		t.Fatalf("budget: %+v %d %v", r, n, e)
	}
}
