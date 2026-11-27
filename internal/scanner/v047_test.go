package scanner

import "testing"

func TestV047CanonicalTopLevelCoverage(t *testing.T) {
	input := []ParameterAssessment{
		{Workflow: "fi", Method: "GET", URL: "http://127.0.0.1:8080/verification/fi/?page=default.php", Parameter: "page", Outcome: "not_observed"},
		{Workflow: "fi", Method: "GET", URL: "http://127.0.0.1:8080/verification/fi/", Parameter: "page", Outcome: "confirmed"},
		{Workflow: "sql", Method: "GET", URL: "http://127.0.0.1:8080/sql.php?item=1", Parameter: "item", Outcome: "not_observed"},
		{Workflow: "sql", Method: "GET", URL: "http://127.0.0.1:8080/sql.php?item=2", Parameter: "item", Outcome: "inconclusive", Reason: "database driver unavailable"},
		{Workflow: "fi", Method: "POST", URL: "http://127.0.0.1:8080/verification/fi/", Parameter: "page", Outcome: "skipped"},
	}
	got := CanonicalParameterAssessments(input)
	if len(got) != 3 {
		t.Fatalf("expected 3 canonical entries, got %+v", got)
	}
	if got[0].Method != "GET" || got[0].Outcome != "confirmed" || got[0].URL != "http://127.0.0.1:8080/verification/fi/" {
		t.Fatalf("wrong GET entry %+v", got[0])
	}
	if got[1].Method != "POST" || got[2].Outcome != "inconclusive" || got[2].Reason != "database driver unavailable" {
		t.Fatalf("lost method distinction or inconclusive: %+v", got)
	}
	if len(input) != 5 || input[0].URL != "http://127.0.0.1:8080/verification/fi/?page=default.php" {
		t.Fatal("original evidence mutated")
	}
}
