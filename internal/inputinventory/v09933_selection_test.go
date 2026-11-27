package inputinventory

import "testing"

func TestV09933SelectionReview(t *testing.T) {
	inv := Inventory{Target:"http://127.0.0.1/",Inputs:[]Input{{Method:"POST",Endpoint:"http://127.0.0.1/submit",Parameter:"message",Decision:"needs_approval"},{Method:"GET",Endpoint:"http://127.0.0.1/search",Parameter:"q",Decision:"candidate_only"},{Method:"GET",Endpoint:"http://127.0.0.1/admin",Parameter:"token",Decision:"manual_review"}}}
	r := ReviewSelection(inv,Composition{Target:inv.Target})
	if len(r.Rows)!=3 || len(r.Dependencies)!=0 || r.Rows[0].Decision!="needs_approval" || r.Rows[1].Decision!="manual_review" || r.Rows[2].Decision!="manual_review" { t.Fatalf("unexpected review: %+v",r) }
}
