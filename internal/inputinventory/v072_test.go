package inputinventory

import (
	"strings"
	"testing"

	"github.com/YOUR_USERNAME/php-assessment/internal/scanner"
)

func TestV072AmbiguousSameActionBlocksCandidate(t *testing.T) {
	endpoint := "http://127.0.0.1/search.php"
	r := scanner.Report{Target: "http://127.0.0.1/", Forms: []scanner.Form{
		{ID: "form_1234567890abcdef", Page: "http://127.0.0.1/start.php", Action: endpoint, Method: "GET", Fields: []string{"search"}, Controls: []scanner.FormControl{{Name: "search", Type: "text", Role: "testable_input"}}},
		{ID: "form_abcdef0123456789", Page: "http://127.0.0.1/start.php", Action: endpoint, Method: "GET", Fields: []string{"search", "csrf_token"}, Controls: []scanner.FormControl{{Name: "search", Type: "text", Role: "testable_input"}, {Name: "csrf_token", Type: "hidden", Role: "support_field"}}},
	}}
	inv, err := Build(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, in := range inv.Inputs {
		if in.Parameter == "search" && (in.Decision != "manual_review" || in.Category != "ambiguous_form_binding") {
			t.Fatalf("ambiguous field was made candidate: %+v", in)
		}
	}
	plan, err := Plan(inv)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := BuildTemplates(inv, plan)
	if err != nil {
		t.Fatal(err)
	}
	if err = ValidateTemplates(bundle); err != nil {
		t.Fatal(err)
	}
	prep, err := Prepare(bundle)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range prep.Requests {
		if p.Parameter == "search" && p.Decision != "blocked" {
			t.Fatalf("ambiguous form prepared: %+v", p)
		}
	}
}
func TestV072UniqueFormIdentityPreserved(t *testing.T) {
	r := scanner.Report{Target: "http://127.0.0.1/", Forms: []scanner.Form{{ID: "form_1234567890abcdef", Page: "http://127.0.0.1/", Action: "http://127.0.0.1/search.php", Method: "GET", Fields: []string{"search", "token"}, Controls: []scanner.FormControl{{Name: "search", Type: "text", Role: "testable_input"}, {Name: "token", Type: "hidden", Role: "support_field"}}}}}
	inv, err := Build(r)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := Plan(inv)
	if err != nil {
		t.Fatal(err)
	}
	b, err := BuildTemplates(inv, plan)
	if err != nil {
		t.Fatal(err)
	}
	prep, err := Prepare(b)
	if err != nil {
		t.Fatal(err)
	}
	if prep.Summary.NeedsRuntimeConfirmation != 1 {
		t.Fatalf("unexpected summary %+v", prep.Summary)
	}
	for _, p := range prep.Requests {
		if p.Parameter == "search" {
			if p.FormID != "form_1234567890abcdef" || p.Decision != "needs_runtime_confirmation" {
				t.Fatalf("unexpected request %+v", p)
			}
			if !strings.Contains(strings.Join(p.Outstanding, ","), "runtime_support_field_values_required") {
				t.Fatalf("missing runtime state gate %+v", p)
			}
		}
	}
}
