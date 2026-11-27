package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fixtureCoverageForTest() coverageFile {
	c := coverageFile{Version: "0.99.37-coverage", Scope: "purpose_built_local_php_fixture_only", Target: "http://127.0.0.1:18098", Decision: "passed_scoped", Requests: 22, MaxRequests: 22}
	ids := []string{"R2_runtime_prerequisite", "R3_public_upload_control", "R3_private_upload_control", "R3_php_execution_control", "R3_php_rejection_control", "R4_positive_negative", "R7_outside_root_marker", "R8_anonymous_controls", "R8_authenticated_controls"}
	counts := []int{1, 4, 2, 4, 2, 2, 2, 2, 3}
	for i, id := range ids {
		c.Checks = append(c.Checks, coverageCheck{ID: id, Requirement: expectedCoverage[id], Status: "passed", HTTPRequests: counts[i]})
	}
	for _, r := range []string{"R2", "R3", "R4", "R7", "R8"} {
		c.Limitations = append(c.Limitations, r+": deployment applicability NOT assessed")
	}
	return c
}
func saveCoverageTest(t *testing.T, c coverageFile) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "lab.json")
	raw, e := json.Marshal(c)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(p, raw, 0600); e != nil {
		t.Fatal(e)
	}
	return p
}
func TestCoverageReviewPreservesScopedStatus(t *testing.T) {
	p := saveCoverageTest(t, fixtureCoverageForTest())
	r, e := reviewCoverage(p)
	if e != nil {
		t.Fatal(e)
	}
	if r.Status != "passed_scoped" || r.VerifiedChecks != 9 || r.RequestCount != 22 || len(r.RequirementIDs) != 5 || len(r.SourceSHA256) != 64 {
		t.Fatalf("bad review: %+v", r)
	}
}
func TestCoverageReviewFailsClosed(t *testing.T) {
	cases := map[string]func(*coverageFile){
		"nonloopback":    func(c *coverageFile) { c.Target = "http://example.org:18098" },
		"fail":           func(c *coverageFile) { c.Checks[0].Status = "failed" },
		"duplicate":      func(c *coverageFile) { c.Checks[0] = c.Checks[1] },
		"mapping":        func(c *coverageFile) { c.Checks[0].Requirement = "R7" },
		"budget":         func(c *coverageFile) { c.Requests = 23 },
		"requests":       func(c *coverageFile) { c.Checks[0].HTTPRequests = 2 },
		"missing_limit":  func(c *coverageFile) { c.Limitations = c.Limitations[:4] },
		"wrong_scope":    func(c *coverageFile) { c.Scope = "production_test" },
		"wrong_decision": func(c *coverageFile) { c.Decision = "passed" },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			c := fixtureCoverageForTest()
			change(&c)
			if _, e := reviewCoverage(saveCoverageTest(t, c)); e == nil {
				t.Fatal("invalid coverage accepted")
			}
		})
	}
}
func TestCoverageReviewAcceptsBOMWithoutHashNormalization(t *testing.T) {
	c := fixtureCoverageForTest()
	p := saveCoverageTest(t, c)
	b, _ := os.ReadFile(p)
	_ = os.WriteFile(p, append([]byte{0xef, 0xbb, 0xbf}, b...), 0600)
	r, e := reviewCoverage(p)
	if e != nil {
		t.Fatal(e)
	}
	if len(r.SourceSHA256) != 64 {
		t.Fatal("missing digest")
	}
}
func TestCoverageReviewRejectsInvalidJSON(t *testing.T) {
	p := filepath.Join(t.TempDir(), "invalid.json")
	_ = os.WriteFile(p, []byte("not json"), 0600)
	_, err := reviewCoverage(p)
	if err == nil || !strings.Contains(err.Error(), "JSON") {
		t.Fatal(err)
	}
}
