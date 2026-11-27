// r2integrate consolidates independent scoped R2 fixture reports.
// It never sends network requests or elevates fixture checks into exploit confirmation.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type Check struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}
type Mode struct {
	Mode       string  `json:"mode"`
	SAPI       string  `json:"sapi"`
	Workers    int     `json:"distinct_workers_observed"`
	WorkerPIDs []int   `json:"worker_pids"`
	Checks     []Check `json:"checks"`
}
type Input struct {
	Schema      int             `json:"schema_version"`
	Requirement string          `json:"requirement"`
	Decision    string          `json:"decision"`
	Fixture     string          `json:"fixture"`
	Runtime     string          `json:"runtime"`
	Requests    int             `json:"requests"`
	Checks      []Check         `json:"checks"`
	Modes       []Mode          `json:"modes"`
	FixtureSHA  json.RawMessage `json:"fixture_sha256"`
	Limitations []string        `json:"limitations"`
}
type Source struct {
	Kind         string `json:"kind"`
	Path         string `json:"path"`
	SHA256       string `json:"sha256"`
	FixtureFiles int    `json:"verified_fixture_files"`
	Checks       int    `json:"passed_checks"`
	Requests     int    `json:"requests"`
	Runtime      string `json:"runtime"`
}
type Area struct {
	ID             string   `json:"id"`
	Classification string   `json:"classification"`
	Evidence       []string `json:"evidence"`
	Limitations    string   `json:"limitations"`
}
type Report struct {
	Schema      int      `json:"schema_version"`
	Requirement string   `json:"requirement"`
	Decision    string   `json:"decision"`
	Sources     []Source `json:"sources"`
	Areas       []Area   `json:"areas"`
	Pending     []string `json:"pending"`
	Limitations []string `json:"limitations"`
}

var files = map[string][]string{
	"fpm": {"compose.yaml", "nginx/default.conf", "fpm/restricted.ini", "fpm/observable.ini", "fpm/pool.conf", "app/runtime.php", "app/multipart.php", "app/worker.php"},
	"cgi": {"compose.yaml", "Dockerfile", "lighttpd.conf", "app/runtime.php", "app/query.php", "app/state.php", "app/session.php"},
}

func hash(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
func readReport(path string) (Input, string, error) {
	var r Input
	b, e := os.ReadFile(path)
	if e != nil {
		return r, "", e
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if e = dec.Decode(&r); e != nil {
		return r, "", e
	}
	var extra any
	if e = dec.Decode(&extra); e == nil {
		return r, "", errors.New("extra JSON document")
	}
	if !errors.Is(e, io.EOF) {
		return r, "", e
	}
	return r, hash(b), nil
}
func safeRoot(root string) (string, error) {
	p, e := filepath.EvalSymlinks(root)
	if e != nil {
		return "", e
	}
	i, e := os.Stat(p)
	if e != nil {
		return "", e
	}
	if !i.IsDir() {
		return "", errors.New("fixture root is not a directory")
	}
	return p, nil
}
func verifyFiles(root string, r Input, kind string) (int, error) {
	if kind == "cli" {
		var recorded string
		if e := json.Unmarshal(r.FixtureSHA, &recorded); e != nil {
			return 0, e
		}
		b, e := os.ReadFile(filepath.Join(root, "index.php"))
		if e != nil {
			return 0, e
		}
		if hash(b) != recorded {
			return 0, errors.New("CLI fixture hash mismatch")
		}
		return 1, nil
	}
	var hs map[string]string
	if e := json.Unmarshal(r.FixtureSHA, &hs); e != nil {
		return 0, e
	}
	if len(hs) != len(files[kind]) {
		return 0, fmt.Errorf("%s fixture file count mismatch", kind)
	}
	base, e := safeRoot(root)
	if e != nil {
		return 0, e
	}
	for _, rel := range files[kind] {
		recorded, ok := hs[rel]
		if !ok {
			return 0, fmt.Errorf("%s missing fixture hash %s", kind, rel)
		}
		path, e := filepath.EvalSymlinks(filepath.Join(base, filepath.FromSlash(rel)))
		if e != nil {
			return 0, e
		}
		back, e := filepath.Rel(base, path)
		if e != nil || back == ".." || strings.HasPrefix(back, ".."+string(filepath.Separator)) {
			return 0, errors.New("fixture symlink escapes root")
		}
		b, e := os.ReadFile(path)
		if e != nil {
			return 0, e
		}
		if hash(b) != recorded {
			return 0, fmt.Errorf("%s fixture hash mismatch: %s", kind, rel)
		}
	}
	return len(hs), nil
}
func verifyChecks(checks []Check, required int, kind string) error {
	if len(checks) != required {
		return fmt.Errorf("%s checks: expected %d, got %d", kind, required, len(checks))
	}
	ids := map[string]bool{}
	for _, c := range checks {
		if c.ID == "" || ids[c.ID] || c.Status != "passed" || strings.TrimSpace(c.Detail) == "" {
			return fmt.Errorf("%s invalid/duplicate/nonpassing check %q", kind, c.ID)
		}
		ids[c.ID] = true
	}
	return nil
}
func requiredIDs(kind, mode string) []string {
	switch kind {
	case "cli":
		return []string{"sapi_disabled", "upload_setting_disabled", "progress_setting_disabled", "cleanup_setting_disabled", "multipart_disabled", "sapi_enabled", "upload_setting_enabled", "progress_setting_enabled", "cleanup_setting_enabled", "multipart_enabled"}
	case "cgi":
		return []string{"cgi_sapi", "cgi_settings_reported", "query_vulnora42a", "query_vulnora42b", "request_local_reset_1", "request_local_reset_2", "session_a_first", "session_a_repeat", "session_b_first", "session_a_after_b"}
	case "fpm":
		return []string{mode + "_fpm_sapi", mode + "_uploads", mode + "_progress", mode + "_cleanup", mode + "_multipart", mode + "_worker_observation"}
	}
	return nil
}
func exactChecks(checks []Check, kind, mode string) error {
	required := requiredIDs(kind, mode)
	if err := verifyChecks(checks, len(required), kind); err != nil {
		return err
	}
	expected := map[string]bool{}
	for _, id := range required {
		expected[id] = true
	}
	for _, c := range checks {
		if !expected[c.ID] {
			return fmt.Errorf("%s unexpected check %s", kind, c.ID)
		}
	}
	return nil
}
func validate(r Input, kind, root string) (int, int, error) {
	if r.Schema != 1 || r.Requirement != "R2" || r.Decision != "passed_scoped" || len(r.Limitations) == 0 {
		return 0, 0, fmt.Errorf("%s invalid header or limitations", kind)
	}
	counts := map[string]int{"cli": 10, "fpm": 12, "cgi": 10}
	req := map[string]int{"cli": 4, "fpm": 12, "cgi": 9}
	if r.Requests != req[kind] {
		return 0, 0, fmt.Errorf("%s unexpected request count", kind)
	}
	if kind == "cli" {
		if r.Fixture != "localhost_php_cli_server" || len(r.Modes) != 0 || len(r.Checks) != counts[kind] {
			return 0, 0, errors.New("CLI fixture identity mismatch")
		}
		if e := exactChecks(r.Checks, kind, ""); e != nil {
			return 0, 0, e
		}
	}
	if kind == "cgi" {
		if !strings.Contains(r.Runtime, "php-cgi") || len(r.Modes) != 0 {
			return 0, 0, errors.New("CGI fixture identity mismatch")
		}
		if e := exactChecks(r.Checks, kind, ""); e != nil {
			return 0, 0, e
		}
	}
	if kind == "fpm" {
		if !strings.Contains(r.Runtime, "php-fpm") || len(r.Modes) != 2 || len(r.Checks) != 0 {
			return 0, 0, errors.New("FPM fixture identity mismatch")
		}
		seen := map[string]bool{}
		for _, m := range r.Modes {
			if m.SAPI != "fpm-fcgi" || (m.Mode != "restricted" && m.Mode != "observable") || seen[m.Mode] || m.Workers < 1 {
				return 0, 0, errors.New("FPM mode or worker observation invalid")
			}
			seen[m.Mode] = true
			if len(m.WorkerPIDs) != m.Workers {
				return 0, 0, errors.New("FPM reported worker count/PID mismatch")
			}
			pids := map[int]bool{}
			for _, pid := range m.WorkerPIDs {
				if pid <= 0 || pids[pid] {
					return 0, 0, errors.New("FPM invalid or duplicate worker PID")
				}
				pids[pid] = true
			}
			if e := exactChecks(m.Checks, "fpm", m.Mode); e != nil {
				return 0, 0, e
			}
		}
	}
	n, e := verifyFiles(root, r, kind)
	return counts[kind], n, e
}
func integrate(paths, roots map[string]string, root string) (Report, error) {
	out := Report{Schema: 1, Requirement: "R2", Decision: "review_required", Sources: []Source{}, Areas: []Area{}, Pending: []string{}, Limitations: []string{
		"Evidence is from named, isolated PHP fixtures, not arbitrary real deployments.",
		"Passing CGI query parsing does not demonstrate resistance to argument injection.",
		"FPM worker PIDs and CGI userland/session counters do not establish native worker memory safety.",
		"No CVE exploitability, memory corruption or PHP2Shell confirmation is inferred.",
	}}
	for _, kind := range []string{"cli", "fpm", "cgi"} {
		p := paths[kind]
		if strings.TrimSpace(p) == "" {
			return out, fmt.Errorf("missing %s report", kind)
		}
		r, h, e := readReport(p)
		if e != nil {
			return out, fmt.Errorf("%s report: %w", kind, e)
		}
		n, fi, e := validate(r, kind, filepath.Join(root, roots[kind]))
		if e != nil {
			return out, fmt.Errorf("%s report rejected: %w", kind, e)
		}
		out.Sources = append(out.Sources, Source{Kind: kind, Path: filepath.Base(p), SHA256: h, FixtureFiles: fi, Checks: n, Requests: r.Requests, Runtime: map[string]string{"cli": "PHP CLI built-in server", "fpm": "PHP-FPM via Nginx", "cgi": "PHP-CGI via Lighttpd"}[kind]})
	}
	out.Areas = []Area{
		{"sapi_and_deployment", "scoped_observed", []string{"cli", "fpm", "cgi"}, "SAPI identification does not prove applicability of any CGI advisory."},
		{"multipart_session_settings", "scoped_observed", []string{"cli", "fpm"}, "Configuration and benign upload handling do not establish native memory safety."},
		{"cgi_argument_handling", "unverified", []string{"cgi"}, "CGI query round-trip did not exercise argument injection behavior or mitigation."},
		{"persistent_worker_state", "unverified", []string{"fpm", "cgi"}, "Worker identifiers and userland/session checks are not native stale-state tests."},
		{"memory_corruption", "unverified", []string{}, "No controlled native-memory positive/negative reference was provided."},
		{"advisory_applicability", "unverified", []string{}, "No verified, version-specific vendor advisory mapping or patch evidence provided."},
	}
	out.Pending = []string{"Verified vendor advisory/version/patch applicability mapping", "CGI argument-processing prerequisite evidence", "Native worker/stale-state evidence with controlled positive and negative cases", "Independent reviewer approval and R2 acceptance integration"}
	return out, nil
}
func run(cli, fpm, cgi, root, output string) error {
	rep, e := integrate(map[string]string{"cli": cli, "fpm": fpm, "cgi": cgi}, map[string]string{"cli": "lab/r2", "fpm": "lab/r2fpm", "cgi": "lab/r2cgi"}, root)
	if e != nil {
		return e
	}
	b, e := json.MarshalIndent(rep, "", "  ")
	if e != nil {
		return e
	}
	if e = os.WriteFile(output, append(b, '\n'), 0600); e != nil {
		return e
	}
	sort.Strings(rep.Pending)
	fmt.Printf("R2 evidence integration: %s (%d scoped sources, %d checks verified); %s\n", rep.Decision, len(rep.Sources), rep.Sources[0].Checks+rep.Sources[1].Checks+rep.Sources[2].Checks, output)
	return nil
}
func main() {
	cli := flag.String("cli", "", "CLI report JSON")
	fpm := flag.String("fpm", "", "FPM report JSON")
	cgi := flag.String("cgi", "", "CGI report JSON")
	root := flag.String("root", ".", "project root containing lab fixtures")
	output := flag.String("output", "r2-integrated-v09943.json", "output evidence report")
	flag.Parse()
	if e := run(*cli, *fpm, *cgi, *root, *output); e != nil {
		fmt.Fprintln(os.Stderr, "R2 integration rejected:", e)
		os.Exit(1)
	}
}
