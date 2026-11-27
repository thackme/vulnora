package main

import (
	"encoding/json"
	"testing"
)

func TestReconcile(t *testing.T) {
	i := Inventory{Schema: "v09948-r4r5-source-signals-v1", Scanned: 22, Signals: []Signal{{"R4", "mutillidae/a.php", 12, "unserialize"}, {"R5", "dvwa/source/low.php", 20, "shell_exec"}}}
	b, _ := json.Marshal(i)
	p := Prior{}
	p.Checks = append(p.Checks, struct {
		Area   string `json:"area"`
		Name   string `json:"name"`
		Status string `json:"status"`
		Detail string `json:"detail"`
	}{"R5", "dvwa_command_operator", "passed_scoped", "not_demonstrated: markers missing"})
	r, e := reconcile(i, b, &p, []byte(`{}`))
	if e != nil || len(r.Checks) != 3 || r.Checks[0].Status != "source_candidate" || r.Checks[2].Status != "not_demonstrated" || r.Decision != "review_required" {
		t.Fatalf("bad reconcile: %+v %v", r, e)
	}
}
func TestInvalid(t *testing.T) {
	_, e := reconcile(Inventory{Schema: "bad"}, nil, nil, nil)
	if e == nil {
		t.Fatal("expected schema rejection")
	}
}

func TestIncompleteInventoryDoesNotClaimNegative(t *testing.T) {
	i := Inventory{Schema: "v09948-r4r5-source-signals-v1", Scanned: 340, Errors: 340}
	b, _ := json.Marshal(i)
	r, e := reconcile(i, b, nil, nil)
	if e != nil || r.Checks[0].Status != "inconclusive" || r.Checks[1].Status != "inconclusive" {
		t.Fatalf("incomplete inventory must be inconclusive: %+v, %v", r, e)
	}
}
