package profile

import (
	"encoding/json"
	"github.com/YOUR_USERNAME/php-assessment/internal/scanner"
	"os"
	"path/filepath"
	"testing"
)

func v051Inputs() (Loaded, scanner.Report) {
	p := Loaded{Manifest: Manifest{ID: "v051", Name: "Fixture", AllowedHosts: []string{"127.0.0.1"}, Checks: []Check{
		{WorkflowID: "fi", Directory: "./examples", Mode: "active", Discovery: &Discovery{PathSuffix: "/old/doc.php", Parameter: "page", Category: "file_path_input"}},
		{WorkflowID: "sql", Directory: "./examples", Mode: "active", Discovery: &Discovery{PathSuffix: "/old/sql.php", Parameter: "item", Category: "identifier_input"}},
	}}}
	r := scanner.Report{Status: "completed", Target: "http://127.0.0.1:8080/new/", Endpoints: []scanner.Endpoint{
		{URL: "http://127.0.0.1:8080/new/doc.php?page=index", Parameters: []string{"page"}},
		{URL: "http://127.0.0.1:8080/new/sql.php?record=1", Parameters: []string{"record"}},
		{URL: "http://127.0.0.1:8080/private/secret.php?key=s", Parameters: []string{"key"}},
		{URL: "http://evil.example/new/evil.php?token=a", Parameters: []string{"token"}},
	}, Forms: []scanner.Form{{Method: "GET", Action: "http://127.0.0.1:8080/new/doc.php", Fields: []string{"page"}}, {Method: "POST", Action: "http://127.0.0.1:8080/new/write.php", Fields: []string{"action"}}}}
	return p, r
}
func TestV051DiscoveryDedupAndScope(t *testing.T) {
	p, r := v051Inputs()
	bm, err := p.DiscoverBindingMap(r)
	if err != nil {
		t.Fatal(err)
	}
	if len(bm.Options) != 2 || len(bm.Options[0].Candidates) != 3 {
		t.Fatalf("unexpected candidates %+v", bm)
	}
	for _, c := range bm.Options[0].Candidates {
		if c.Parameter == "key" || c.Parameter == "token" {
			t.Fatalf("unsafe discovered parameter %+v", c)
		}
		if c.Parameter == "action" && (c.Method != "POST" || c.ExecutionSupported || !c.RequiresStateReview) {
			t.Fatalf("POST form not safely annotated %+v", c)
		}
		if c.Parameter == "page" && len(c.Evidence) != 2 {
			t.Fatalf("query and form weren't deduplicated %+v", c)
		}
	}
}
func TestV051SelectionsRejectInventedAndDuplicate(t *testing.T) {
	p, r := v051Inputs()
	original := filepath.Join(t.TempDir(), "profile.json")
	dest := filepath.Join(t.TempDir(), "other.json")
	good := []BindingSelection{{WorkflowID: "fi", Endpoint: "http://127.0.0.1:8080/new/doc.php", Parameter: "page"}, {WorkflowID: "sql", Endpoint: "http://127.0.0.1:8080/new/sql.php", Parameter: "record"}}
	output, err := p.ApplyBindingSelections(r, good, original, dest)
	if err != nil {
		t.Fatal(err)
	}
	if output.Checks[1].Discovery.Parameter != "record" || output.Checks[1].Discovery.PathSuffix != "/new/sql.php" || output.Checks[1].Discovery.Confidence != "low" {
		t.Fatalf("unexpected mapping %+v", output)
	}
	if output.Checks[0].Directory == "./examples" {
		t.Fatal("directory not rebased for output location")
	}
	if err := SaveReboundProfile(dest, output); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	var m Manifest
	if err = json.Unmarshal(data, &m); err != nil || m.ID != "v051-rebound" {
		t.Fatalf("invalid saved profile %v %+v", err, m)
	}
	bad := append([]BindingSelection(nil), good...)
	bad[1].Parameter = "not_observed"
	if _, err := p.ApplyBindingSelections(r, bad, original, dest); err == nil {
		t.Fatal("accepted undiscovered parameter")
	}
	bad = append([]BindingSelection(nil), good...)
	bad[1].Endpoint = bad[0].Endpoint
	bad[1].Parameter = bad[0].Parameter
	if _, err := p.ApplyBindingSelections(r, bad, original, dest); err == nil {
		t.Fatal("accepted reused exact input")
	}
	bad = append([]BindingSelection(nil), good...)
	bad[0].Endpoint = "http://127.0.0.1:8080/private/secret.php"
	if _, err := p.ApplyBindingSelections(r, bad, original, dest); err == nil {
		t.Fatal("accepted out of scope")
	}
}
func TestV051UntrustedReportRejected(t *testing.T) {
	p, r := v051Inputs()
	r.Target = "https://example.com/new/"
	if _, err := p.DiscoverBindingMap(r); err == nil {
		t.Fatal("accepted external target")
	}
	_, r = v051Inputs()
	r.Status = "incomplete"
	if _, err := p.DiscoverBindingMap(r); err == nil {
		t.Fatal("accepted incomplete report")
	}
}
