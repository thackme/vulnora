// p368attach attaches already-completed loopback PHP R3/R4/R8 scans to the
// original v0.99.48 manifest. It performs no network requests or acceptance.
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
	"strings"
)

type scan struct {
	Target               string `json:"target"`
	Status               string `json:"status"`
	Scope                string `json:"scope"`
	ParameterAssessments []struct {
		Workflow string `json:"workflow"`
		Outcome  string `json:"outcome"`
	} `json:"parameter_assessments"`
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

var checks = []struct {
	Area, Workflow string
	Outcomes       map[string]bool
	Dest           string
}{
	{"R3", "r3-generic-upload-policy-bounded", map[string]bool{"retrieval_observed": true, "policy_controls_observed": true}, "p368-attached-r3.json"},
	{"R4", "r4-php-serialized-post-bounded", map[string]bool{"observed": true}, "p368-attached-r4.json"},
	{"R8", "r8-controlled-session-lifecycle", map[string]bool{"controls_observed": true}, "p368-attached-r8.json"},
}

func digest(b []byte) string          { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func formatted(v any) ([]byte, error) { return json.MarshalIndent(v, "", "  ") }
func validate(raw []byte, c int) (scan, error) {
	var s scan
	if err := json.Unmarshal(raw, &s); err != nil {
		return s, err
	}
	if s.Status != "completed" || (s.Scope != "path" && s.Scope != "host" && s.Scope != "origin") {
		return s, errors.New("scan incomplete or scope missing")
	}
	u, err := url.Parse(s.Target)
	if err != nil || u.User != nil || u.Hostname() != "127.0.0.1" || u.Scheme != "http" {
		return s, errors.New("expected explicit loopback HTTP fixture target")
	}
	match := false
	for _, a := range s.ParameterAssessments {
		if a.Workflow == checks[c].Workflow && checks[c].Outcomes[a.Outcome] {
			match = true
		}
	}
	if !match {
		return s, fmt.Errorf("no qualifying %s parameter assessment", checks[c].Area)
	}
	return s, nil
}
func generate(root, sourceManifest string, paths [3]string) error {
	manifestRaw, err := os.ReadFile(sourceManifest)
	if err != nil {
		return err
	}
	var m manifest
	if err = json.Unmarshal(manifestRaw, &m); err != nil {
		return err
	}
	if m.SchemaVersion != 1 || len(m.Deployments) == 0 {
		return errors.New("invalid existing deployment manifest")
	}
	const depID = "p368-live-bounded-r3-r4-r8"
	for _, d := range m.Deployments {
		if d.ID == depID {
			return errors.New("P368 deployment already exists in input manifest; use canonical historical manifest")
		}
	}
	b := bundle{SchemaVersion: 1, DeploymentID: depID, Environment: map[string]string{"os": "Windows or Linux; see source scans", "web_server": "PHP local loopback fixtures; see source scans", "sapi": "built-in HTTP server; independent SAPI verification required"}}
	type staged struct {
		name string
		raw  []byte
	}
	var stagedFiles []staged
	for i, p := range paths {
		if p == "" {
			return fmt.Errorf("missing %s input", checks[i].Area)
		}
		raw, e := os.ReadFile(p)
		if e != nil {
			return fmt.Errorf("%s report: %w", checks[i].Area, e)
		}
		s, e := validate(raw, i)
		if e != nil {
			return fmt.Errorf("%s report: %w", checks[i].Area, e)
		}
		b.Evidence = append(b.Evidence, entry{checks[i].Dest, digest(raw), s.Target, s.Status})
		stagedFiles = append(stagedFiles, staged{checks[i].Dest, raw})
	}
	bb, e := formatted(b)
	if e != nil {
		return e
	}
	const bundleName = "p368-attached-live-bundle.json"
	m.Deployments = append(m.Deployments, deployment{ID: depID, Runtime: "Local PHP loopback bounded R3/R4/R8 controls (source scans independently recorded)", Target: "http://127.0.0.1/", Authorized: true, Executed: true, EvidenceFile: bundleName, EvidenceSHA256: digest(bb), CheckIDs: []string{"R3", "R4", "R8"}, Reviewer: "self-review-pending-independent-approval"})
	mb, e := formatted(m)
	if e != nil {
		return e
	}
	// All scans are validated before writing. Do not overwrite existing attachment files.
	stagedFiles = append(stagedFiles, staged{bundleName, bb})
	for _, f := range stagedFiles {
		dest := filepath.Join(root, f.name)
		if _, e := os.Stat(dest); e == nil {
			return fmt.Errorf("refusing to overwrite %s", dest)
		} else if !os.IsNotExist(e) {
			return e
		}
	}
	out := filepath.Join(root, "release", "v09948-deployments-p368.json")
	if _, e := os.Stat(out); e == nil {
		return fmt.Errorf("refusing to overwrite %s", out)
	} else if !os.IsNotExist(e) {
		return e
	}
	if e := os.MkdirAll(filepath.Dir(out), 0755); e != nil {
		return e
	}
	for _, f := range stagedFiles {
		if e := os.WriteFile(filepath.Join(root, f.name), f.raw, 0600); e != nil {
			return e
		}
	}
	if e := os.WriteFile(out, mb, 0600); e != nil {
		return e
	}
	fmt.Printf("Attached R3/R4/R8 evidence to %s; approval remains pending.\n", strings.TrimPrefix(out, root+string(filepath.Separator)))
	return nil
}
func main() {
	root := flag.String("root", ".", "repository root")
	manifest := flag.String("manifest", "release/v09948-deployments.json", "original deployment manifest")
	r3 := flag.String("r3", "p368-r3-retrieval.json", "saved R3 scan")
	r4 := flag.String("r4", "p366-r4-positive.json", "saved R4 scan")
	r8 := flag.String("r8", "p368-r8-lifecycle.json", "saved R8 scan")
	flag.Parse()
	src := *manifest
	if !filepath.IsAbs(src) {
		src = filepath.Join(*root, src)
	}
	if err := generate(*root, src, [3]string{*r3, *r4, *r8}); err != nil {
		fmt.Fprintln(os.Stderr, "P368 attachment failed:", err)
		os.Exit(1)
	}
}
