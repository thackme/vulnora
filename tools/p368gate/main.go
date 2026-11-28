// p368gate consolidates existing scanner evidence without performing network requests
// or changing the v1 scope acceptance register.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type assessment struct {
	Workflow string `json:"workflow"`
	Method   string `json:"method"`
	Outcome  string `json:"outcome"`
	URL      string `json:"url"`
	Reason   string `json:"reason"`
}
type scan struct {
	Target     string `json:"target"`
	Timestamp  string `json:"timestamp"`
	Status     string `json:"status"`
	AuthStatus string `json:"auth_status"`
	Stats      struct {
		Errors         int `json:"errors"`
		ActiveRequests int `json:"active_requests"`
	} `json:"stats"`
	Assessments []assessment `json:"parameter_assessments"`
}
type scope struct {
	Entries []struct {
		ID     string `json:"id"`
		Status string `json:"status"`
	} `json:"entries"`
}
type summaryItem struct {
	Deployment string `json:"Deployment"`
	Base       string `json:"Base"`
	Status     string `json:"Status"`
	Reason     string `json:"Reason"`
}
type evidence struct {
	Area     string `json:"area"`
	Source   string `json:"source"`
	SHA256   string `json:"sha256"`
	Target   string `json:"target"`
	Workflow string `json:"workflow"`
	Outcome  string `json:"outcome"`
	Category string `json:"category"`
	Notes    string `json:"notes"`
}
type discrepancy struct {
	Deployment    string `json:"deployment"`
	SummaryStatus string `json:"summary_status"`
	ScanStatus    string `json:"scan_status"`
	Resolution    string `json:"resolution"`
}
type report struct {
	SchemaVersion           int                 `json:"schema_version"`
	Decision                string              `json:"decision"`
	ScopeEntries            int                 `json:"scope_entries"`
	PendingScope            int                 `json:"pending_scope"`
	Sources                 map[string]string   `json:"source_sha256"`
	Evidence                []evidence          `json:"evidence"`
	DeploymentDiscrepancies []discrepancy       `json:"deployment_discrepancies,omitempty"`
	PerArea                 map[string][]string `json:"per_area_gaps"`
	Outstanding             []string            `json:"outstanding"`
}

func load(path string, value any) (string, error) {
	b, e := os.ReadFile(path)
	if e != nil {
		return "", e
	}
	if len(b) > 10<<20 {
		return "", errors.New("file exceeds 10 MiB")
	}
	if e = json.Unmarshal(b, value); e != nil {
		return "", fmt.Errorf("%s: %w", path, e)
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:]), nil
}
func relevant(w string) (string, string) {
	switch w {
	case "r3-generic-upload-policy-bounded":
		return "R3", "policy_control"
	case "r4-php-serialized-post-bounded":
		return "R4", "deserialization_control"
	case "r8-session-access-evidence":
		return "R8", "session_access"
	case "generic-sql-post", "generic-sql-get", "dvwa-sql-region", "dvwa-sql-blind-status":
		return "R6", "boolean_comparison"
	case "r5-dvwa-command-bounded":
		return "R5", "lab_command_control"
	case "automatic-reflection-triage":
		return "R9", "reflection_outside_r1_r9" // reflection evidence does not satisfy R9
	}
	return "", ""
}
func ingest(r *report, path string, seen map[string]bool) error {
	var s scan
	h, e := load(path, &s)
	if e != nil {
		return e
	}
	if s.Status != "completed" || s.Target == "" || s.Stats.Errors != 0 {
		return fmt.Errorf("%s: only completed, zero-error scans accepted as evidence", path)
	}
	startEvidence := len(r.Evidence)
	r.Sources[path] = h
	for _, a := range s.Assessments {
		area, category := relevant(a.Workflow)
		if area == "" || category == "reflection_outside_r1_r9" {
			continue
		}
		if a.Outcome == "skipped" || a.Outcome == "inconclusive" || a.Outcome == "not_assessed" {
			continue
		}
		if area == "R3" && a.Outcome != "policy_controls_observed" && a.Outcome != "retrieval_observed" && a.Outcome != "retrieval_not_observed" {
			continue
		}
		if area == "R4" && a.Outcome != "observed" && a.Outcome != "not_observed" {
			continue
		}
		if area == "R8" && (a.Outcome != "applicability_observed" || s.AuthStatus != "authenticated_verified_with_cookie") {
			continue
		}
		key := area + "|" + h + "|" + a.Workflow + "|" + a.Outcome + "|" + a.URL
		if seen[key] {
			continue
		}
		seen[key] = true
		notes := "behavioral control only; not an exploitability finding"
		if area == "R3" && a.Outcome == "retrieval_observed" {
			category = "inert_upload_retrieval_control"
			notes = "explicitly approved inert file retrieval observed; no script execution or exploitability claim"
		}
		if area == "R3" && a.Outcome == "retrieval_not_observed" {
			category = "inert_upload_retrieval_negative"
			notes = "approved inert file retrieval was not observed; no safe-upload or exploitability conclusion"
		}
		if area == "R8" {
			notes = "cookie-dependent resource access only; session vulnerability not established"
		}
		if area == "R6" {
			notes = "comparison result only; SQL exploitability not established"
		}
		if area == "R5" {
			notes = "explicitly authorized lab control only"
		}
		r.Evidence = append(r.Evidence, evidence{Area: area, Source: path, SHA256: h, Target: s.Target, Workflow: a.Workflow, Outcome: a.Outcome, Category: category, Notes: notes})
	}
	if err := ingestExtended(r, path, h, seen); err != nil {
		return err
	}
	if len(s.Assessments) == 0 && len(r.Evidence) == startEvidence {
		return fmt.Errorf("%s: no recognized evidence or parameter assessments", path)
	}
	return nil
}
func reconcileSummary(r *report, summaryPath, cgiScanPath string) error {
	if summaryPath == "" && cgiScanPath == "" {
		return nil
	}
	if summaryPath == "" || cgiScanPath == "" {
		return errors.New("both deployment summary and CGI scan required for reconciliation")
	}
	var items []summaryItem
	h, e := load(summaryPath, &items)
	if e != nil {
		return e
	}
	r.Sources[summaryPath] = h
	var s scan
	h, e = load(cgiScanPath, &s)
	if e != nil {
		return e
	}
	r.Sources[cgiScanPath] = h
	for _, x := range items {
		if x.Deployment != "php-cgi" {
			continue
		}
		if x.Base == "" || x.Base != s.Target {
			return errors.New("CGI scan target does not match deployment summary base")
		}
		if x.Status != "passed_scoped" && s.Status == "completed" && s.AuthStatus == "authenticated_verified_with_cookie" && s.Stats.Errors == 0 {
			r.DeploymentDiscrepancies = append(r.DeploymentDiscrepancies, discrepancy{Deployment: "php-cgi", SummaryStatus: x.Status, ScanStatus: s.Status, Resolution: "later scan demonstrates functional completion; earlier connection failure remains unresolved until independently explained"})
		}
		return nil
	}
	return errors.New("php-cgi missing from summary")
}
func run(scopePath string, scans []string, summary, cgi string) (report, error) {
	r := report{SchemaVersion: 1, Decision: "review_required", Sources: map[string]string{}, PerArea: map[string][]string{}}
	var s scope
	h, e := load(scopePath, &s)
	if e != nil {
		return r, e
	}
	r.Sources[scopePath] = h
	r.ScopeEntries = len(s.Entries)
	if r.ScopeEntries != 31 {
		return r, fmt.Errorf("scope contract must contain 31 requirements, got %d", r.ScopeEntries)
	}
	for _, entry := range s.Entries {
		if entry.Status != "accepted" {
			r.PendingScope++
		}
	}
	seen := map[string]bool{}
	for _, path := range scans {
		if strings.TrimSpace(path) == "" {
			continue
		}
		if e = ingest(&r, path, seen); e != nil {
			return r, e
		}
	}
	if e = reconcileSummary(&r, summary, cgi); e != nil {
		return r, e
	}
	sort.Slice(r.Evidence, func(i, j int) bool {
		a, b := r.Evidence[i], r.Evidence[j]
		if a.Area != b.Area {
			return a.Area < b.Area
		}
		if a.Workflow != b.Workflow {
			return a.Workflow < b.Workflow
		}
		return a.Source < b.Source
	})
	for i := 1; i <= 9; i++ {
		area := fmt.Sprintf("R%d", i)
		r.PerArea[area] = []string{"Full positive/negative, configuration and exploitation evidence requires independent acceptance"}
	}
	r.PerArea["R2"] = append(r.PerArea["R2"], "Native PHP memory/CGI and vendor-specific prerequisites cannot be inferred from version headers or scanned forms")
	r.PerArea["R3"] = append(r.PerArea["R3"], "Upload storage, retrieval and execution controls not established by policy-only observations")
	r.PerArea["R4"] = append(r.PerArea["R4"], "Object-wakeup control does not demonstrate exploitable gadget chains")
	r.PerArea["R8"] = append(r.PerArea["R8"], "Session lifecycle and authorization negatives require separate verification")
	r.Outstanding = []string{fmt.Sprintf("%d/31 requirements remain outside automated sign-off", r.PendingScope), "R1-R9 positive, negative and exploitability acceptance remains review-required", "Track B deployment provenance and runtime prerequisites require independent approval", "Mentor review and later v0.99.49/v0.99.50 release gates are not bypassed"}
	return r, nil
}
func main() {
	scopePath := flag.String("scope", "release/v1-scope.json", "31-requirement scope contract")
	scans := flag.String("scans", "", "comma-separated completed scanner JSON evidence (e.g. R3, R4, DVWA)")
	summary := flag.String("deployment-summary", "", "optional deployment summary")
	cgi := flag.String("cgi-scan", "", "optional PHP-CGI detailed scan")
	output := flag.String("output", "p368-batch-acceptance.json", "report path")
	flag.Parse()
	var paths []string
	if *scans != "" {
		for _, v := range strings.Split(*scans, ",") {
			paths = append(paths, strings.TrimSpace(v))
		}
	}
	r, e := run(*scopePath, paths, *summary, *cgi)
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	b, e := json.MarshalIndent(r, "", "  ")
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	if e = os.MkdirAll(filepath.Dir(*output), 0755); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	if e = os.WriteFile(*output, append(b, '\n'), 0600); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	fmt.Printf("P368: %s; mapped evidence records %d; pending scope %d/%d; %s\n", r.Decision, len(r.Evidence), r.PendingScope, r.ScopeEntries, *output)
}
