package inputinventory

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/YOUR_USERNAME/php-assessment/internal/scanner"
)

func TestV071OfflineTemplatePreservesSupportNoValues(t *testing.T) {
	report := scanner.Report{Target: "http://127.0.0.1:8080/", Forms: []scanner.Form{
		{Action: "http://127.0.0.1:8080/search.php", Method: "GET", Enctype: "application/x-www-form-urlencoded", Fields: []string{"id", "Submit", "csrf_token"}, Controls: []scanner.FormControl{{Name: "id", Type: "text", Role: "testable_input", Required: true}, {Name: "Submit", Type: "submit", Role: "submit_control"}, {Name: "csrf_token", Type: "hidden", Role: "support_field"}}},
		{Action: "http://127.0.0.1:8080/message.php", Method: "POST", Enctype: "application/x-www-form-urlencoded", Fields: []string{"message"}, Controls: []scanner.FormControl{{Name: "message", Type: "text", Role: "testable_input"}}},
	}}
	inv, err := Build(report)
	if err != nil {
		t.Fatal(err)
	}
	p, err := Plan(inv)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := BuildTemplates(inv, p)
	if err != nil {
		t.Fatal(err)
	}
	if err = ValidateTemplates(bundle); err != nil {
		t.Fatal(err)
	}
	if bundle.Summary.Total != 4 || bundle.Summary.CandidateUnverified != 1 || bundle.Summary.NeedsReview != 1 || bundle.Summary.Blocked != 2 {
		t.Fatalf("unexpected summary: %+v", bundle.Summary)
	}
	for _, template := range bundle.Templates {
		if template.Parameter == "id" {
			if len(template.Controls) != 3 || template.Operation != "verify.sql_semantic_controls" {
				t.Fatalf("missing supporting fields: %+v", template)
			}
			if !strings.Contains(strings.Join(template.MissingPrerequisites, ","), "runtime_support_field_values_required") {
				t.Fatal("hidden value precondition missing")
			}
		}
		if template.Parameter == "csrf_token" && template.Operation != "" {
			t.Fatal("support field became executable candidate")
		}
	}
	blob, _ := json.Marshal(bundle)
	if strings.Contains(string(blob), "SECRET_TOKEN_VALUE") {
		t.Fatal("unexpected secret or executable content")
	}
}
func TestV071RejectMismatchedPlanAndUnsafeDescriptors(t *testing.T) {
	inv := Inventory{Target: "http://127.0.0.1:8080/", Inputs: []Input{{Method: "GET", Endpoint: "http://127.0.0.1:8080/search.php", Parameter: "search", Category: "text_input", Decision: "candidate_only", CandidateOperations: []string{"response.compare"}}}}
	plan, _ := Plan(inv)
	plan.Target = "http://other.invalid/"
	if _, err := BuildTemplates(inv, plan); err == nil {
		t.Fatal("accepted target mismatch")
	}
	plan.Target = inv.Target
	b, err := BuildTemplates(inv, plan)
	if err != nil {
		t.Fatal(err)
	}
	b.Templates[0].Endpoint = "http://elsewhere.invalid/search.php"
	if err := ValidateTemplates(b); err == nil {
		t.Fatal("accepted out-of-scope template")
	}
	b.Templates[0].Endpoint = "http://127.0.0.1:8080/search.php?secret=123"
	if err := ValidateTemplates(b); err == nil {
		t.Fatal("accepted parameter values")
	}
}
func TestV071RejectForgedCandidate(t *testing.T) {
	inv := Inventory{Target: "http://127.0.0.1:8080/", Inputs: []Input{{Method: "POST", Endpoint: "http://127.0.0.1:8080/reset.php", Parameter: "password", Decision: "manual_review"}}}
	plan := BindingPlan{Target: inv.Target, Proposals: []Proposal{{Method: "POST", Endpoint: inv.Inputs[0].Endpoint, Parameter: "password", Decision: "candidate_unverified", Operation: "verify.canary"}}}
	if _, err := BuildTemplates(inv, plan); err == nil {
		t.Fatal("forged POST candidate accepted")
	}
}
