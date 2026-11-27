package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func sample() []byte {
	b, _ := json.Marshal(map[string]any{"target": "http://127.0.0.1:8080/", "status": "completed", "scope": "path", "stats": map[string]any{"errors": 0, "active_requests": 5}, "chain_assessments": []any{map[string]string{"rule_id": "php-cross-weakness-vulnerable", "kind": "chain", "status": "verified", "stage_one": "verified", "stage_two": "verified"}}})
	return b
}
func TestVerifiedChainAndNegativeControls(t *testing.T) {
	raw := sample()
	if _, e := validate(raw); e != nil {
		t.Fatal(e)
	}
	var v map[string]any
	for _, tc := range []struct {
		field string
		val   any
	}{{"target", "http://example.com/"}, {"status", "incomplete"}, {"scope", "host"}, {"chain_assessments", []any{map[string]string{"rule_id": "php-cross-weakness-vulnerable", "kind": "chain", "status": "inconclusive", "stage_one": "verified", "stage_two": "not_verified"}}}, {"chain_assessments", []any{map[string]string{"rule_id": "arbitrary", "kind": "chain", "status": "verified", "stage_one": "verified", "stage_two": "verified"}}}} {
		if e := json.Unmarshal(raw, &v); e != nil {
			t.Fatal(e)
		}
		v[tc.field] = tc.val
		b, _ := json.Marshal(v)
		if _, e := validate(b); e == nil {
			t.Fatalf("accepted negative %s", tc.field)
		}
	}
}
func TestManifestAttachmentPreservesOriginal(t *testing.T) {
	d := t.TempDir()
	old := manifest{SchemaVersion: 1, Deployments: []deployment{{ID: "existing", EvidenceFile: "old.json"}}}
	b, _ := json.Marshal(old)
	mp := filepath.Join(d, "manifest.json")
	cp := filepath.Join(d, "chain.json")
	if e := os.WriteFile(mp, b, 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(cp, sample(), 0600); e != nil {
		t.Fatal(e)
	}
	if e := generate(d, mp, cp); e != nil {
		t.Fatal(e)
	}
	after, e := os.ReadFile(mp)
	if e != nil || string(after) != string(b) {
		t.Fatal("source manifest modified")
	}
	out, e := os.ReadFile(filepath.Join(d, "release", "v09948-deployments-p368-chain.json"))
	if e != nil {
		t.Fatal(e)
	}
	var m manifest
	if e = json.Unmarshal(out, &m); e != nil {
		t.Fatal(e)
	}
	if len(m.Deployments) != 2 || m.Deployments[1].Reviewer != "self-review-pending-independent-approval" {
		t.Fatalf("invalid manifest: %+v", m)
	}
	saved, e := os.ReadFile(filepath.Join(d, m.Deployments[1].EvidenceFile))
	if e != nil || sha(saved) != m.Deployments[1].EvidenceSHA256 {
		t.Fatal("bad bundle digest", e)
	}
	if e = generate(d, mp, cp); e == nil {
		t.Fatal("overwrote attached evidence")
	}
}
