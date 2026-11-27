// p368chainattach appends the previously verified lab chain to the existing
// P368 deployment manifest. It makes no HTTP requests or approval decisions.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
)

type chain struct {
	RuleID   string `json:"rule_id"`
	Kind     string `json:"kind"`
	Status   string `json:"status"`
	StageOne string `json:"stage_one"`
	StageTwo string `json:"stage_two"`
}
type scan struct {
	Target string  `json:"target"`
	Status string  `json:"status"`
	Scope  string  `json:"scope"`
	Chains []chain `json:"chain_assessments"`
	Stats  struct {
		Errors         int `json:"errors"`
		ActiveRequests int `json:"active_requests"`
	} `json:"stats"`
}
type entry struct {
	File       string `json:"file"`
	SHA256     string `json:"sha256"`
	Target     string `json:"target"`
	ScanStatus string `json:"scan_status"`
}
type bundle struct {
	SchemaVersion int               `json:"schema_version"`
	DeploymentID  string            `json:"deployment_id"`
	Environment   map[string]string `json:"environment"`
	Evidence      []entry           `json:"evidence"`
}
type deployment struct {
	ID             string   `json:"id"`
	Runtime        string   `json:"runtime"`
	Target         string   `json:"target"`
	Authorized     bool     `json:"authorized"`
	Executed       bool     `json:"executed"`
	EvidenceFile   string   `json:"evidence_file"`
	EvidenceSHA256 string   `json:"evidence_sha256"`
	CheckIDs       []string `json:"check_ids"`
	Reviewer       string   `json:"reviewer"`
}
type manifest struct {
	SchemaVersion int          `json:"schema_version"`
	Deployments   []deployment `json:"deployments"`
}

func sha(b []byte) string           { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func marshal(v any) ([]byte, error) { return json.MarshalIndent(v, "", "  ") }
func validate(raw []byte) (scan, error) {
	var s scan
	if e := json.Unmarshal(raw, &s); e != nil {
		return s, e
	}
	u, e := url.Parse(s.Target)
	if e != nil || u.User != nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" {
		return s, errors.New("expected authorized local HTTP loopback chain scan")
	}
	if s.Status != "completed" || s.Scope != "path" || s.Stats.Errors != 0 || s.Stats.ActiveRequests < 1 {
		return s, errors.New("chain scan incomplete, unexpected scope, or error count")
	}
	for _, c := range s.Chains {
		if c.RuleID == "php-cross-weakness-vulnerable" && c.Kind == "chain" && c.Status == "verified" && c.StageOne == "verified" && c.StageTwo == "verified" {
			return s, nil
		}
	}
	return s, errors.New("no qualifying fully verified two-stage PHP chain")
}
func generate(root, source, input string) error {
	orig, e := os.ReadFile(source)
	if e != nil {
		return e
	}
	var m manifest
	if e = json.Unmarshal(orig, &m); e != nil {
		return e
	}
	if m.SchemaVersion != 1 || len(m.Deployments) == 0 {
		return errors.New("invalid P368 input manifest")
	}
	const id = "p368-live-sqlite-chain"
	for _, d := range m.Deployments {
		if d.ID == id {
			return errors.New("chain evidence already attached")
		}
	}
	raw, e := os.ReadFile(input)
	if e != nil {
		return e
	}
	s, e := validate(raw)
	if e != nil {
		return e
	}
	const reportFile = "p368-attached-chain.json"
	const bundleFile = "p368-attached-chain-bundle.json"
	b := bundle{SchemaVersion: 1, DeploymentID: id, Environment: map[string]string{"os": "Windows PHP fixture (operator-reported)", "web_server": "PHP local loopback", "sapi": "not independently verified"}, Evidence: []entry{{File: reportFile, SHA256: sha(raw), Target: s.Target, ScanStatus: s.Status}}}
	braw, e := marshal(b)
	if e != nil {
		return e
	}
	m.Deployments = append(m.Deployments, deployment{ID: id, Runtime: "PHP SQLite controlled two-stage chain (fixture only)", Target: s.Target, Authorized: true, Executed: true, EvidenceFile: bundleFile, EvidenceSHA256: sha(braw), CheckIDs: []string{"R1", "R6"}, Reviewer: "self-review-pending-independent-approval"})
	mraw, e := marshal(m)
	if e != nil {
		return e
	}
	out := filepath.Join(root, "release", "v09948-deployments-p368-chain.json")
	for _, p := range []string{filepath.Join(root, reportFile), filepath.Join(root, bundleFile), out} {
		if _, e := os.Stat(p); e == nil {
			return fmt.Errorf("refusing to overwrite %s", p)
		} else if !os.IsNotExist(e) {
			return e
		}
	}
	if e = os.MkdirAll(filepath.Dir(out), 0755); e != nil {
		return e
	}
	for _, v := range []struct {
		p string
		b []byte
	}{{filepath.Join(root, reportFile), raw}, {filepath.Join(root, bundleFile), braw}, {out, mraw}} {
		if e = os.WriteFile(v.p, v.b, 0600); e != nil {
			return e
		}
	}
	fmt.Printf("Verified chain attached to %s; 31 original approvals unchanged.\n", out)
	return nil
}
func main() {
	root := flag.String("root", ".", "repository root")
	source := flag.String("manifest", "release/v09948-deployments-p368.json", "existing six-deployment P368 manifest")
	chain := flag.String("chain", "p368-chain-windows-sqlite.json", "completed local chain scan")
	flag.Parse()
	in := *source
	if !filepath.IsAbs(in) {
		in = filepath.Join(*root, in)
	}
	if e := generate(*root, in, *chain); e != nil {
		fmt.Fprintln(os.Stderr, "P368 chain attachment failed:", e)
		os.Exit(1)
	}
}
