package assessment

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestV09950ExplicitSourceJSONBoundedEffectPreserved(t *testing.T) {
	input := filepath.Join(t.TempDir(), "scan.json")
	raw := `{"target":"http://127.0.0.1/","status":"completed","findings":[{"name":"Authorized bounded effect","status":"confirmed","severity":"medium","url":"http://127.0.0.1/proof","evidence":"proof attested","verified_effect":"harmless bounded command interpretation","exploitability_status":"bounded_effect_verified"},{"name":"Unverified risk","status":"potential","url":"http://127.0.0.1/other","verified_effect":"unsupported","exploitability_status":"bounded_effect_verified"}]}`
	if err := os.WriteFile(input, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	r, err := BuildUnifiedReport([]string{input}, "")
	if err != nil {
		t.Fatal(err)
	}
	matrix := r.Matrix()
	if len(matrix) != 2 || matrix[0].VerifiedEffect != "harmless bounded command interpretation" || matrix[0].ExploitabilityAssessment != "Source-described bounded effect" || matrix[0].ExploitabilityStatus != "not_established" {
		t.Fatalf("incorrect bounded status: %+v", matrix)
	}
	if matrix[1].VerifiedEffect != "" || matrix[1].ExploitabilityAssessment != "Not established" {
		t.Fatalf("potential promoted: %+v", matrix[1])
	}
	if !strings.Contains(r.Markdown(), "harmless bounded command interpretation") {
		t.Fatal("report lost effect")
	}
}
