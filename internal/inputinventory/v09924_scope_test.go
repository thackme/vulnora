package inputinventory

import (
 "testing"
 "github.com/YOUR_USERNAME/php-assessment/internal/scanner"
)

func TestV09924ScopeReview(t *testing.T) {
 r := scanner.Report{Target:"http://127.0.0.1/lab/", Scope:"path", Endpoints:[]scanner.Endpoint{{URL:"http://127.0.0.1/lab/view.php?id=1"},{URL:"http://127.0.0.1/lab-other/view.php?id=1"},{URL:"http://example.invalid/lab/view.php?id=1"}}, Forms:[]scanner.Form{{ID:"fixture", Page:"http://127.0.0.1/lab/page.php", Action:"http://127.0.0.1/lab/view.php",Method:" get ",Fields:[]string{"id"}}}}
 got, err:=Build(r)
 if err!=nil {t.Fatal(err)}
 if got.Summary.Total!=3 || got.Summary.CandidateOnly!=1 || got.Summary.ManualReview!=2 {t.Fatalf("unexpected summary: %+v",got.Summary)}
 for _, in:=range got.Inputs {
  if in.Decision=="manual_review" && (len(in.CandidateOperations)!=0 || in.FormID!="") {t.Fatalf("out of scope candidate: %+v",in)}
  if in.Decision=="candidate_only" && (in.FormID!="fixture" || len(in.Sources)!=2) {t.Fatalf("binding lost: %+v",in)}
 }
}
