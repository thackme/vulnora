package inputinventory

import (
	"github.com/YOUR_USERNAME/php-assessment/internal/scanner"
	"strings"
	"testing"
)

func TestInventoryDedupAndSafety(t *testing.T) {
	r := scanner.Report{Target: "http://127.0.0.1/", Endpoints: []scanner.Endpoint{{URL: "http://127.0.0.1/product.php?id=2&search=hi", Parameters: []string{"id", "search"}}}, Forms: []scanner.Form{{Action: "http://127.0.0.1/product.php", Method: "GET", Fields: []string{"id"}}, {Action: "http://127.0.0.1/delete.php", Method: "POST", Fields: []string{"delete", "csrf_token"}}, {Action: "http://127.0.0.1/submit", Method: "POST", Fields: []string{"comment"}}}}
	got, err := Build(r)
	if err != nil {
		t.Fatal(err)
	}
	if got.Summary.Total != 5 || got.Summary.CandidateOnly != 2 || got.Summary.ManualReview != 2 || got.Summary.NeedsApproval != 1 {
		t.Fatalf("unexpected summary %+v", got.Summary)
	}
	for _, in := range got.Inputs {
		if strings.Contains(in.Endpoint, "?") {
			t.Fatalf("query value exposed: %+v", in)
		}
	}
	for _, in := range got.Inputs {
		if in.Parameter == "id" {
			if len(in.Sources) != 2 || in.Decision != "candidate_only" {
				t.Fatalf("GET dedup failed %+v", in)
			}
		}
	}
}
func TestNoPayloadLeakAndSensitiveControls(t *testing.T) {
	r := scanner.Report{Endpoints: []scanner.Endpoint{{URL: "http://127.0.0.1/x?name=%3Cscript%3Ealert(1)%3C/script%3E&password=SECRET"}}}
	got, err := Build(r)
	if err != nil {
		t.Fatal(err)
	}
	if got.Summary.Total != 2 {
		t.Fatal(got.Summary)
	}
	for _, in := range got.Inputs {
		if strings.Contains(in.Endpoint, "SECRET") || strings.Contains(in.Endpoint, "script") {
			t.Fatalf("query leaked: %s", in.Endpoint)
		}
		if in.Parameter == "password" && in.Decision != "manual_review" {
			t.Fatal(in)
		}
	}
}
func TestMethodSeparateAndAdminReview(t *testing.T) {
	r := scanner.Report{Forms: []scanner.Form{{Action: "http://127.0.0.1/item", Method: "GET", Fields: []string{"id"}}, {Action: "http://127.0.0.1/item", Method: "POST", Fields: []string{"id"}}, {Action: "http://127.0.0.1/setup.php", Method: "GET", Fields: []string{"id"}}}}
	got, err := Build(r)
	if err != nil {
		t.Fatal(err)
	}
	if got.Summary.CandidateOnly != 1 || got.Summary.NeedsApproval != 1 || got.Summary.ManualReview != 1 {
		t.Fatal(got.Summary)
	}
}

func TestDocumentSelectorInventoryOnly(t *testing.T) {
	r := scanner.Report{Endpoints: []scanner.Endpoint{{URL: "http://127.0.0.1/view.php?page=viewer&PathToDocument=example.txt"}}}
	got, err := Build(r)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, in := range got.Inputs {
		if in.Parameter == "PathToDocument" {
			found = true
			if in.Category != "file_or_path_selector" || in.Decision != "manual_review" || len(in.CandidateOperations) != 0 || strings.Contains(in.Endpoint, "?") {
				t.Fatalf("unexpected document selector: %+v", in)
			}
		}
	}
	if !found {
		t.Fatal("document selector missing")
	}
}
