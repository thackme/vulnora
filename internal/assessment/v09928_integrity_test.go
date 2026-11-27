package assessment

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestV09928SourceHash(t *testing.T) {
	p := filepath.Join(t.TempDir(),"test.json")
	b := []byte(`{"target":"http://127.0.0.1/","status":"completed","findings":[]}`)
	if err := os.WriteFile(p,b,0600); err != nil { t.Fatal(err) }
	r,err := BuildUnifiedReport([]string{p},"")
	if err != nil { t.Fatal(err) }
	if r.Sources[0].SHA256 != fmt.Sprintf("%x",sha256.Sum256(b)) { t.Fatal("source hash mismatch") }
}

func TestV09928IntegrityReview(t *testing.T) {
	r := UnifiedReport{Sources:[]SourceSummary{{File:"a.json"},{File:"b.json"}},Confirmed:[]EvidenceEntry{{Severity:"medium"},{}},NegativeControls:[]EvidenceEntry{{SourceFiles:[]string{"a.json","a.json"}}}}
	x := r.IntegrityReview()
	if len(x.MissingSeverity)!=1 || x.MissingSeverity[0]!="confirmed:2" || len(x.NegativeControlsBySource)!=2 || x.NegativeControlsBySource[0].Count!=1 || x.NegativeControlsBySource[1].Count!=0 { t.Fatalf("unexpected review: %+v",x) }
}
