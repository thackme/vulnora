package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Patch 18 ensures unknown native state is never inferred as safe or vulnerable.
func TestPatch18NativeEvidenceStates(t *testing.T) {
	in, root := specimen(t)
	proof := []byte("controlled synthetic evidence for classification test only")
	if err := os.WriteFile(filepath.Join(root, "native.txt"), proof, 0600); err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(proof)
	sha := hex.EncodeToString(hash[:])
	mk := func(k, v string) Observation {
		return Observation{Key: k, Value: v, Source: "native.txt", EvidenceSHA256: sha}
	}
	tests := []struct{ name, worker, memory, wantWorker, wantMemory string }{
		{"missing", "", "", "not_assessed", "not_assessed"},
		{"explicit not assessed", "not_assessed", "not_assessed", "not_assessed", "not_assessed"},
		{"inconclusive", "inconclusive", "inconclusive", "inconclusive", "inconclusive"},
		{"passed scoped", "passed", "passed", "isolation_test_passed_in_scope", "test_passed_in_scope"},
		{"anomaly reported", "failed", "failed", "isolation_anomaly_reported", "test_anomaly_reported"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cp := in
			cp.Observations = append([]Observation(nil), in.Observations...)
			if tc.worker != "" {
				cp.Observations = append(cp.Observations, mk("worker_isolation_test", tc.worker))
			}
			if tc.memory != "" {
				cp.Observations = append(cp.Observations, mk("memory_safety_test", tc.memory))
			}
			// Resource limits are an independently recorded config condition,
			// never a surrogate for the native test itself.
			cp.Observations = append(cp.Observations, mk("memory_limit", "bounded"))
			values, err := validate(cp, root)
			if err != nil {
				t.Fatal(err)
			}
			r := evaluate(cp, []byte("{}"), values)
			if r.Decision != "review_required" {
				t.Fatalf("decision upgraded: %s", r.Decision)
			}
			areas := map[string]string{}
			for _, a := range r.Reviews {
				areas[a.ID] = a.Classification
			}
			if areas["worker_state"] != tc.wantWorker || areas["memory_handling"] != tc.wantMemory {
				t.Fatalf("worker=%q memory=%q expected %q / %q", areas["worker_state"], areas["memory_handling"], tc.wantWorker, tc.wantMemory)
			}
		})
	}
}
func TestPatch18RejectsInvalidNativeEvidence(t *testing.T) {
	in, root := specimen(t)
	p := []byte("fixture")
	if err := os.WriteFile(filepath.Join(root, "native.txt"), p, 0600); err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(p)
	in.Observations = append(in.Observations, Observation{Key: "memory_safety_test", Value: "safe", Source: "native.txt", EvidenceSHA256: hex.EncodeToString(h[:])})
	if _, err := validate(in, root); err == nil {
		t.Fatal("unsupported claim accepted")
	}
	in.Observations[len(in.Observations)-1].Value = "passed"
	in.Observations[len(in.Observations)-1].EvidenceSHA256 = strings.Repeat("0", 64)
	if _, err := validate(in, root); err == nil {
		t.Fatal("tampered provenance accepted")
	}
}
