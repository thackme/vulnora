package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func specimen(t *testing.T) (Input, string) {
	t.Helper()
	root := t.TempDir()
	b := []byte("operator config attestation: sandbox CGI")
	if err := os.WriteFile(filepath.Join(root, "proof.txt"), b, 0600); err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(b)
	return Input{SchemaVersion: 1, Scope: "authorized_deployment_review", Target: "test-fixture", Authorization: "lab-owner-approval", Observations: []Observation{{Key: "php_sapi", Value: "cgi-fcgi", Source: "proof.txt", EvidenceSHA256: hex.EncodeToString(h[:])}, {Key: "cgi_handler_exposed", Value: "yes", Source: "proof.txt", EvidenceSHA256: hex.EncodeToString(h[:])}, {Key: "cgi_argument_controls", Value: "unprotected", Source: "proof.txt", EvidenceSHA256: hex.EncodeToString(h[:])}, {Key: "cgi_force_redirect", Value: "off", Source: "proof.txt", EvidenceSHA256: hex.EncodeToString(h[:])}}}, root
}
func TestCGIEvidenceDoesNotConfirmExploit(t *testing.T) {
	in, root := specimen(t)
	v, err := validate(in, root)
	if err != nil {
		t.Fatal(err)
	}
	out := evaluate(in, []byte("{}"), v)
	if out.Decision != "review_required" || out.Reviews[0].Classification != "prerequisites_indicated" {
		t.Fatalf("unexpected %+v", out)
	}
	for _, a := range out.Reviews[1:] {
		want := "unverified"
		if a.ID == "worker_state" || a.ID == "memory_handling" {
			want = "not_assessed"
		}
		if a.Classification != want {
			t.Fatalf("unexpected %+v", a)
		}
	}
}
func TestProtectedHandler(t *testing.T) {
	in, root := specimen(t)
	in.Observations[2].Value = "protected"
	v, err := validate(in, root)
	if err != nil {
		t.Fatal(err)
	}
	if got := evaluate(in, nil, v).Reviews[0].Classification; got != "mitigation_observed_in_scope" {
		t.Fatal(got)
	}
}
func TestFailClosedEvidence(t *testing.T) {
	in, root := specimen(t)
	cases := []struct {
		name   string
		modify func(*Input)
	}{
		{"missing authorization", func(i *Input) { i.Authorization = "" }},
		{"wrong hash", func(i *Input) { i.Observations[0].EvidenceSHA256 = strings.Repeat("0", 64) }},
		{"path escape", func(i *Input) { i.Observations[0].Source = "../proof.txt" }},
		{"unknown", func(i *Input) { i.Observations[0].Key = "unknown" }},
		{"duplicate", func(i *Input) { i.Observations = append(i.Observations, i.Observations[0]) }},
		{"invalid value", func(i *Input) { i.Observations[0].Value = "maybe" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			copy := in
			copy.Observations = append([]Observation{}, in.Observations...)
			tc.modify(&copy)
			if _, err := validate(copy, root); err == nil {
				t.Fatal("expected fail-closed rejection")
			}
		})
	}
}
