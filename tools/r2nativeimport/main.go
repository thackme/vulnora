// r2nativeimport converts real, locally saved PHP upstream PHPT results into
// a source report suitable for Vulnora's offline evidence-report command.
// It does not run tests or claim a memory exploit.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

const commit = "e5f75febc8e5e843e298c254be11ba85d5109efe"
const testName = "ghsa-g3vh-838c-65v7.phpt"

var counts = regexp.MustCompile(`(?m)^Tests (failed|passed|skipped)\s*:\s*(\d+)`)

type sourceRecord struct {
	Version  string `json:"version"`
	Log      string `json:"log"`
	ExitCode string `json:"exit_code"`
}

type native struct {
	AdvisoryID           string `json:"advisory_id"`
	TestCommit           string `json:"test_commit"`
	AffectedVersion      string `json:"affected_version"`
	FixedVersion         string `json:"fixed_version"`
	AffectedResult       string `json:"affected_result"`
	FixedResult          string `json:"fixed_result"`
	AffectedLogSHA256    string `json:"affected_log_sha256"`
	FixedLogSHA256       string `json:"fixed_log_sha256"`
	DiffSHA256           string `json:"diff_sha256"`
	FailureDetail        string `json:"failure_detail"`
	NativeMemoryEffect   string `json:"native_memory_effect"`
	RemoteExploitability string `json:"remote_exploitability"`
}

type report struct {
	Target     string `json:"target"`
	Status     string `json:"status"`
	Assessment string `json:"assessment"`
	Native     native `json:"native_r2_regression"`
}

func safeRead(path string, max int64) ([]byte, error) {
	stat, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if stat.Size() > max {
		return nil, fmt.Errorf("input %s exceeds %d bytes", filepath.Base(path), max)
	}
	return os.ReadFile(path)
}
func sha(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func summarize(b []byte, version string, exit int) (string, error) {
	t := string(b)
	if !strings.Contains(t, testName) || !strings.Contains(t, "PHP_VERSION : "+version) {
		return "", errors.New("log lacks expected test and version identity")
	}
	vals := map[string]int{}
	for _, m := range counts.FindAllStringSubmatch(t, -1) {
		n, e := strconv.Atoi(m[2])
		if e != nil {
			return "", e
		}
		vals[m[1]] = n
	}
	if len(vals) != 3 {
		return "", errors.New("missing test counts")
	}
	if vals["skipped"] != 0 {
		return "", errors.New("upstream test skipped")
	}
	if version == "8.3.36" && vals["failed"] == 1 && vals["passed"] == 0 && exit == 1 {
		return "failed", nil
	}
	if version == "8.3.37" && vals["failed"] == 0 && vals["passed"] == 1 && exit == 0 {
		return "passed", nil
	}
	return "", fmt.Errorf("unexpected counts for PHP %s: %v exit=%d", version, vals, exit)
}
func evaluate(dir, diffPath string) (report, error) {
	raw, err := safeRead(filepath.Join(dir, "nonasan-results.json"), 1<<20)
	if err != nil {
		return report{}, err
	}
	var records []sourceRecord
	// Windows PowerShell 5.1 Set-Content -Encoding UTF8 prepends a BOM.
	// Strip only that optional UTF-8 signature before decoding JSON.
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	if err = json.Unmarshal(raw, &records); err != nil {
		return report{}, err
	}
	if len(records) != 2 {
		return report{}, errors.New("exactly two version records required")
	}
	n := native{AdvisoryID: "CVE-2026-129481", TestCommit: commit, AffectedVersion: "8.3.36", FixedVersion: "8.3.37", NativeMemoryEffect: "not_established", RemoteExploitability: "not_established"}
	visited := map[string]bool{}
	for _, rec := range records {
		if visited[rec.Version] {
			return report{}, errors.New("duplicate version")
		}
		visited[rec.Version] = true
		if rec.Version != "8.3.36" && rec.Version != "8.3.37" {
			return report{}, errors.New("unexpected PHP version")
		}
		if rec.Log != "nonasan-"+rec.Version+".log" {
			return report{}, errors.New("unexpected log filename")
		}
		exit, err := strconv.Atoi(rec.ExitCode)
		if err != nil {
			return report{}, err
		}
		b, err := safeRead(filepath.Join(dir, rec.Log), 1<<20)
		if err != nil {
			return report{}, err
		}
		result, err := summarize(b, rec.Version, exit)
		if err != nil {
			return report{}, err
		}
		if rec.Version == "8.3.36" {
			n.AffectedResult = result
			n.AffectedLogSHA256 = sha(b)
		} else {
			n.FixedResult = result
			n.FixedLogSHA256 = sha(b)
		}
	}
	diff, err := safeRead(diffPath, 1<<20)
	if err != nil {
		return report{}, err
	}
	d := string(diff)
	if !strings.Contains(d, "bool(false)") || !strings.Contains(d, "bool(true)") || !strings.Contains(d, "The WARNING does not match expected message") || !strings.Contains(d, "The NOTICE does not match expected message") {
		return report{}, errors.New("affected PHPT diff lacks expected worker-lifecycle diagnostic")
	}
	n.DiffSHA256 = sha(diff)
	n.FailureDetail = "expected bool(true), actual bool(false); missing expected PHP-FPM WARNING/NOTICE worker shutdown messages"
	return report{Target: "local PHP-FPM regression fixtures (8.3.36 vs 8.3.37)", Status: "completed", Assessment: "local_r2_worker_lifecycle_regression", Native: n}, nil
}
func main() {
	dir := flag.String("evidence-dir", "evidence", "directory containing original nonasan-results.json and both raw logs")
	diff := flag.String("diff", "", "affected-version .diff collected separately from the container")
	output := flag.String("output", "p389-r2-native-evidence.json", "standalone offline evidence report")
	flag.Parse()
	if *diff == "" {
		fmt.Fprintln(os.Stderr, "-diff is required; do not infer the failure reason from FAIL alone")
		os.Exit(2)
	}
	r, err := evaluate(*dir, *diff)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err = os.WriteFile(*output, append(b, '\n'), 0600); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("R2 upstream FPM worker-lifecycle differential: affected=failed fixed=passed; native memory exploitability=not_established; %s\n", *output)
}
