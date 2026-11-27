package profile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/YOUR_USERNAME/php-assessment/internal/scanner"
)

func TestV052POSTDiscoveryHintsButNoExecutionBinding(t *testing.T) {
	p, r := v051Inputs()
	r.Forms = append(r.Forms, scanner.Form{Page: r.Target, Action: "http://127.0.0.1:8080/new/account.php", Method: "POST", Fields: []string{"csrf_token", "email"}})
	bm, err := p.DiscoverBindingMap(r)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range bm.Options[0].Candidates {
		if c.Parameter == "email" {
			found = true
			if c.Method != "POST" || c.ExecutionSupported || !c.RequiresStateReview || len(c.StateHints) != 2 {
				t.Fatalf("unexpected state hints: %+v", c)
			}
		}
	}
	if !found {
		t.Fatal("POST input not discovered")
	}
	sel := []BindingSelection{{WorkflowID: "fi", Endpoint: "http://127.0.0.1:8080/new/account.php", Parameter: "email", Method: "POST"}, {WorkflowID: "sql", Endpoint: "http://127.0.0.1:8080/new/sql.php", Parameter: "record", Method: "GET"}}
	if _, err := p.ApplyBindingSelections(r, sel, "profile.json", "rebound.json"); err == nil || !strings.Contains(err.Error(), "unsupported") {
		t.Fatalf("POST binding should be rejected: %v", err)
	}
}
func TestV052BOMSelections(t *testing.T) {
	f := filepath.Join(t.TempDir(), "selections.json")
	raw := append([]byte{0xef, 0xbb, 0xbf}, []byte(`[ { "workflow_id":"fi", "endpoint":"http://127.0.0.1:8080/new/doc.php", "parameter":"page" } ]`)...)
	if err := os.WriteFile(f, raw, 0600); err != nil {
		t.Fatal(err)
	}
	x, err := ReadBindingSelections(f)
	if err != nil || len(x) != 1 || x[0].WorkflowID != "fi" {
		t.Fatalf("BOM parse failed %v %+v", err, x)
	}
}
func TestV052POSTOnlyNotEligible(t *testing.T) {
	p, r := v051Inputs()
	r.Endpoints = nil
	r.Forms = []scanner.Form{{Method: "POST", Action: "http://127.0.0.1:8080/new/update.php", Fields: []string{"csrf_token", "value"}}}
	bm, err := p.DiscoverBindingMap(r)
	if err != nil {
		t.Fatal(err)
	}
	if bm.Options[0].Status != "unsupported_post_only" {
		t.Fatalf("unexpected POST-only decision %+v", bm.Options[0])
	}
}
