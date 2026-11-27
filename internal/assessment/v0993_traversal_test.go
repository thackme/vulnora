package assessment

import "testing"

func TestTraversalEvidencePreserved(t *testing.T) {
 d := t.TempDir()
 positive := testReport(t,d,"positive.json",`{"target":"http://localhost/traversal-positive.php","status":"completed","parameter_assessments":[{"workflow":"generic-path-traversal","method":"GET","url":"http://localhost/traversal-positive.php","parameter":"file","outcome":"observed","reason":"controlled canary marker observed"}]}`)
 negative := testReport(t,d,"negative.json",`{"target":"http://localhost/traversal-secure.php","status":"completed","parameter_assessments":[{"workflow":"generic-path-traversal","method":"GET","url":"http://localhost/traversal-secure.php","parameter":"file","outcome":"not_observed","reason":"bounded controls completed without marker observation"}]}`)
 r,err:=BuildUnifiedReport([]string{positive,negative},"")
 if err!=nil { t.Fatal(err) }
 if len(r.Confirmed)!=0 || len(r.Potential)!=0 || len(r.Observations)!=1 || len(r.NegativeControls)!=1 { t.Fatalf("unexpected summary: %+v",r.Summary) }
 if r.Observations[0].Classification!="observed" || r.Observations[0].Exploitability!="not_established" || r.Matrix()[0].CWE!="CWE-22" { t.Fatalf("unexpected matrix: %+v",r.Matrix()) }
}
