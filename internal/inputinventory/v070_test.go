package inputinventory

import (
	"github.com/YOUR_USERNAME/php-assessment/internal/scanner"
	"testing"
)

func TestV070InventoryRolesAndPlan(t *testing.T) {
	r := scanner.Report{Target: "http://127.0.0.1/", Forms: []scanner.Form{{Action: "http://127.0.0.1/find.php", Method: "GET", Enctype: "application/x-www-form-urlencoded", Fields: []string{"id", "Submit", "csrf_token"}, Controls: []scanner.FormControl{{Name: "id", Type: "text", Role: "testable_input"}, {Name: "Submit", Type: "submit", Role: "submit_control"}, {Name: "csrf_token", Type: "hidden", Role: "support_field"}}}}}
	inv, e := Build(r)
	if e != nil {
		t.Fatal(e)
	}
	if inv.Summary.CandidateOnly != 1 || inv.Summary.ManualReview != 2 {
		t.Fatal(inv.Summary)
	}
	p, e := Plan(inv)
	if e != nil {
		t.Fatal(e)
	}
	if p.Summary.Candidates != 1 || p.Summary.ManualReview != 2 {
		t.Fatalf("unexpected plan %+v", p.Summary)
	}
	for _, item := range p.Proposals {
		if item.ControlRole == "submit_control" && item.Operation != "" {
			t.Fatal(item)
		}
	}
}
func TestV070RejectUnnormalizedPlanURL(t *testing.T) {
	_, err := Plan(Inventory{Inputs: []Input{{Endpoint: "http://127.0.0.1/foo?secret=123", Parameter: "id"}}})
	if err == nil {
		t.Fatal("expected rejection")
	}
}
