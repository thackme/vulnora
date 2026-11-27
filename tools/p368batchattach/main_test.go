package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func fixture(name string) []byte {
	s := scan{Target: "http://127.0.0.1:8080/", Status: "completed", Scope: "path"}
	s.Stats.Active = 5
	finding := func(id, status string) {
		s.Findings = append(s.Findings, struct {
			RuleID string `json:"rule_id"`
			Status string `json:"status"`
		}{id, status})
	}
	param := func(id, outcome string) {
		s.ParameterAssessments = append(s.ParameterAssessments, struct {
			Workflow string `json:"workflow"`
			Outcome  string `json:"outcome"`
		}{id, outcome})
	}
	wf := func(id, outcome string) {
		s.WorkflowOutcomes = append(s.WorkflowOutcomes, struct {
			ID      string `json:"id"`
			Outcome string `json:"outcome"`
		}{id, outcome})
	}
	switch name {
	case "php-general":
		finding("php-version-header", "potential")
	case "php-fi-positive":
		finding("fi-canary", "confirmed")
		s.Observations = append(s.Observations, struct {
			RuleID string `json:"rule_id"`
			Name   string `json:"name"`
		}{Name: "Controlled relative path traversal canary response"})
	case "php-fi-secure":
	case "r3-upload-policy":
		param("r3-generic-upload-policy-bounded", "retrieval_and_php_extension_denied")
	case "r4-deserialization-controls":
		param("r4-php-serialized-post-bounded", "observed")
	case "r8-session-lifecycle":
		param("r8-controlled-session-lifecycle", "controls_observed")
	case "php-verified-chain":
		s.ChainAssessments = append(s.ChainAssessments, struct {
			RuleID   string `json:"rule_id"`
			Status   string `json:"status"`
			StageOne string `json:"stage_one"`
			StageTwo string `json:"stage_two"`
		}{"php-cross-weakness-vulnerable", "verified", "verified", "verified"})
	case "dvwa-authorized-auto":
		s.Target = "http://192.168.28.130/dvwa/"
		s.AuthStatus = "authenticated_verified_with_cookie"
		finding("r5-dvwa-command-bounded", "confirmed")
		param("dvwa-sql-blind-status", "observed")
	}
	_ = wf
	b, _ := json.Marshal(s)
	return b
}
func TestValidateEightScans(t *testing.T) {
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			if _, e := validate(name, fixture(name), "http://192.168.28.130/dvwa/"); e != nil {
				t.Fatal(e)
			}
		})
	}
}
func TestRejectFailures(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*scan)
	}{
		{"r3-upload-policy", func(s *scan) { s.ParameterAssessments[0].Outcome = "policy_controls_observed" }},
		{"r4-deserialization-controls", func(s *scan) { s.ParameterAssessments = nil }},
		{"r8-session-lifecycle", func(s *scan) { s.Stats.Active = 0 }},
		{"php-verified-chain", func(s *scan) { s.ChainAssessments[0].StageTwo = "inconclusive" }},
		{"dvwa-authorized-auto", func(s *scan) { s.AuthStatus = "not-configured" }},
		{"dvwa-authorized-auto", func(s *scan) { s.Target = "http://example.com/dvwa/" }},
		{"php-fi-secure", func(s *scan) {
			s.Observations = append(s.Observations, struct {
				RuleID string `json:"rule_id"`
				Name   string `json:"name"`
			}{Name: "Controlled relative path traversal canary response"})
		}},
	}
	for i, tc := range cases {
		t.Run(tc.name+string(rune('a'+i)), func(t *testing.T) {
			var s scan
			if e := json.Unmarshal(fixture(tc.name), &s); e != nil {
				t.Fatal(e)
			}
			tc.mutate(&s)
			b, _ := json.Marshal(s)
			if _, e := validate(tc.name, b, "http://192.168.28.130/dvwa/"); e == nil {
				t.Fatal("expected rejection")
			}
		})
	}
}
func TestGenerateAndAuditBundle(t *testing.T) {
	root := t.TempDir()
	input := filepath.Join(root, "scans")
	if e := os.MkdirAll(input, 0700); e != nil {
		t.Fatal(e)
	}
	for _, name := range names {
		if e := os.WriteFile(filepath.Join(input, name+".json"), fixture(name), 0600); e != nil {
			t.Fatal(e)
		}
	}
	source := filepath.Join(root, "source.json")
	initial := manifest{SchemaVersion: 1, Deployments: []deployment{{ID: "previous", Authorized: true, Executed: true}}}
	raw, _ := json.Marshal(initial)
	if e := os.WriteFile(source, raw, 0600); e != nil {
		t.Fatal(e)
	}
	if e := generate(root, input, source, "http://192.168.28.130/dvwa/"); e != nil {
		t.Fatal(e)
	}
	if e := generate(root, input, source, "http://192.168.28.130/dvwa/"); e == nil {
		t.Fatal("should reject overwrite")
	}
	after, _ := os.ReadFile(source)
	if string(after) != string(raw) {
		t.Fatal("modified input manifest")
	}
	var m manifest
	out, e := os.ReadFile(filepath.Join(root, "release", outputManifest))
	if e != nil {
		t.Fatal(e)
	}
	if e = json.Unmarshal(out, &m); e != nil {
		t.Fatal(e)
	}
	if len(m.Deployments) != 2 || m.Deployments[1].Reviewer != "self-review-pending-independent-approval" {
		t.Fatal("unexpected approval or deployment count")
	}
	bb, e := os.ReadFile(filepath.Join(root, bundleName))
	if e != nil {
		t.Fatal(e)
	}
	if digest(bb) != m.Deployments[1].EvidenceSHA256 {
		t.Fatal("bundle hash mismatch")
	}
	var b bundle
	if e = json.Unmarshal(bb, &b); e != nil {
		t.Fatal(e)
	}
	if len(b.Evidence) != 8 {
		t.Fatal("missing evidence")
	}
	for _, v := range b.Evidence {
		body, e := os.ReadFile(filepath.Join(root, v.File))
		if e != nil {
			t.Fatal(e)
		}
		if digest(body) != v.SHA256 {
			t.Fatal("scan hash mismatch")
		}
	}
}
