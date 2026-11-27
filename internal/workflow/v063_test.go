package workflow

import (
	"context"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSemanticWorkflowIntegration(t *testing.T) {
	// Uses the same registered operation via a declarative file, not a hard-coded CLI branch.
	dir := t.TempDir()
	def := `{"id":"semantic-test","name":"SQL controls","kind":"observation","result":{"status":"observed","confirmed_when":"proof"},"steps":[
 {"use":"http.get","path":"./records.php","save_as":"base"},
 {"use":"http.parameter_replace","input":"base","parameter":"item","value":"1","save_as":"k_url"},
 {"use":"http.get","input":"k_url","save_as":"known"},
 {"use":"http.parameter_replace","input":"base","parameter":"item","value":"1 AND 1=1","save_as":"t_url"},
 {"use":"http.get","input":"t_url","save_as":"truth"},
 {"use":"http.parameter_replace","input":"base","parameter":"item","value":"1 AND 1=2","save_as":"f_url"},
 {"use":"http.get","input":"f_url","save_as":"false"},
 {"use":"http.parameter_replace","input":"base","parameter":"item","value":"99999","save_as":"m_url"},
 {"use":"http.get","input":"m_url","save_as":"absent"},
 {"use":"verify.sql_semantic_controls","reference_proof":"known","input":"truth","baseline":"false","tested_proof":"absent","parameter":"item","value":"First name: ([^<]+)","save_as":"proof"}
 ]}`
	if err := os.WriteFile(filepath.Join(dir, "test.json"), []byte(def), 0600); err != nil {
		t.Fatal(err)
	}
	defs, err := Load(dir, DefaultRegistry())
	if err != nil {
		t.Fatal(err)
	}
	if len(defs) != 1 {
		t.Fatalf("definitions: %d", len(defs))
	}
	fetch := func(_ context.Context, path string) (contract.Response, error) {
		u := path
		if strings.HasPrefix(u, "./") {
			u = "http://127.0.0.1/" + strings.TrimPrefix(u, "./")
		}
		body := "No rows"
		if strings.Contains(u, "item=1") && !strings.Contains(u, "1%3D2") {
			body = "First name: Alice"
		}
		return contract.Response{URL: u, Method: "GET", Status: 200, Body: body}, nil
	}
	finding, err := Execute(context.Background(), defs[0], DefaultRegistry(), fetch)
	if err != nil {
		t.Fatal(err)
	}
	if finding == nil || finding.Status != "observed" || len(finding.EvidenceRecords) == 0 {
		t.Fatalf("expected observation: %+v", finding)
	}
	found := false
	for _, r := range finding.EvidenceRecords {
		if r.Operation == "verify.sql_semantic_controls" && r.SemanticRelationshipVerified && len(r.SemanticCounts) == 4 {
			found = true
		}
	}
	if !found {
		t.Fatal("missing bounded semantic evidence")
	}
	// Workflow result is not permitted to upgrade semantic evidence to confirmed vulnerability.
	bad := defs[0]
	bad.Kind = "vulnerability"
	bad.Result.Status = "confirmed"
	if err := bad.Validate(DefaultRegistry()); err == nil {
		t.Fatal("semantic-only vulnerability confirmation accepted")
	}
}
