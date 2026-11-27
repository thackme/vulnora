package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestP368ChainMapsOnlyFullyVerifiedNamedControl(t *testing.T) {
	d := t.TempDir()
	const depid = "p368-chain"
	for _, tc := range []struct {
		name, rule, stage2 string
		want               int
	}{{"verified", "php-cross-weakness-vulnerable", "verified", 2}, {"partial", "php-cross-weakness-vulnerable", "not_verified", 0}, {"unknown", "other-chain", "verified", 0}} {
		t.Run(tc.name, func(t *testing.T) {
			scan := map[string]any{"target": "http://127.0.0.1:8080/", "status": "completed", "scope": "path", "chain_assessments": []any{map[string]string{"rule_id": tc.rule, "kind": "chain", "status": "verified", "stage_one": "verified", "stage_two": tc.stage2, "url": "http://127.0.0.1:8080/chain/"}}}
			raw, _ := json.Marshal(scan)
			name := tc.name + ".json"
			if e := os.WriteFile(filepath.Join(d, name), raw, 0600); e != nil {
				t.Fatal(e)
			}
			bn := tc.name + "-bundle.json"
			b := map[string]any{"schema_version": 1, "deployment_id": depid, "evidence": []any{map[string]string{"file": name, "sha256": hashBytes(raw), "target": "http://127.0.0.1:8080/", "scan_status": "completed"}}}
			bb, _ := json.Marshal(b)
			if e := os.WriteFile(filepath.Join(d, bn), bb, 0600); e != nil {
				t.Fatal(e)
			}
			evid, e := loadLiveBundle(d, Deployment{ID: depid, EvidenceFile: bn, EvidenceSHA256: hashBytes(bb), CheckIDs: []string{"R1", "R6"}})
			if e != nil {
				t.Fatal(e)
			}
			if len(evid) != tc.want {
				t.Fatalf("got %d evidence records; want %d", len(evid), tc.want)
			}
			for _, v := range evid {
				if v.EvidenceKind != "chain_control" || v.Outcome != "verified" {
					t.Fatal("incorrect chain classification", v)
				}
			}
		})
	}
}
func hashBytes(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
