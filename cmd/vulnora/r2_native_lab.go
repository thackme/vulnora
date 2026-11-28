package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/YOUR_USERNAME/php-assessment/internal/scanner"
)

// validateR2NativeLabMode restricts native memory diagnostics to the exact, owned
// loopback fixture. Ordinary scans never run Docker or trigger the memory fault.
func validateR2NativeLabMode(target, output string, active, authorized bool) error {
	if !active || !authorized || output == "" {
		return errors.New("-r2-native-lab requires -active -authorize-lab and -output")
	}
	if runtime.GOOS != "windows" {
		return errors.New("-r2-native-lab currently requires Windows PowerShell and local Docker Desktop")
	}
	u, err := url.Parse(target)
	if err != nil || u == nil || u.Scheme != "http" ||
		u.Hostname() != "127.0.0.1" || u.Port() != "18136" ||
		u.EscapedPath() != "/runtime.php" || u.RawQuery != "" ||
		u.Fragment != "" || u.User != nil {
		return errors.New("-r2-native-lab is limited to http://127.0.0.1:18136/runtime.php")
	}
	return nil
}

type r2NativeAcceptance struct {
	Requirement             string          `json:"requirement"`
	Decision                string          `json:"decision"`
	DiagnosticCriterionPass bool            `json:"diagnostic_criterion_pass"`
	AffectedPHP             string          `json:"affected_php"`
	FixedPHP                string          `json:"fixed_php"`
	AllocatorConfiguration  string          `json:"allocator_configuration"`
	ObservedEffect          string          `json:"observed_effect"`
	Checks                  map[string]bool `json:"checks"`
	Artifacts               []struct {
		Path   string `json:"path"`
		Bytes  int64  `json:"bytes"`
		SHA256 string `json:"sha256"`
	} `json:"artifacts"`
}

// verifyR2NativeAcceptance verifies freshly generated raw artifacts, not a
// version string or a self-reported 14/14 number. No evidence outside stageRoot
// may be imported into the result.
func verifyR2NativeAcceptance(stageRoot, manifest string) (*scanner.R2NativeLabEvidence, error) {
	data, err := os.ReadFile(manifest)
	if err != nil {
		return nil, fmt.Errorf("read native lab acceptance: %w", err)
	}
	var record r2NativeAcceptance
	if err := json.Unmarshal(data, &record); err != nil {
		return nil, fmt.Errorf("invalid native acceptance JSON: %w", err)
	}
	if record.Requirement != "R2" ||
		record.Decision != "diagnostic_native_uaf_affected_fixed_comparison_passed" ||
		!record.DiagnosticCriterionPass ||
		record.AffectedPHP != "8.3.36" || record.FixedPHP != "8.3.37" ||
		record.AllocatorConfiguration != "USE_ZEND_ALLOC=0 USE_TRACKED_ALLOC=1" ||
		len(record.Checks) != 14 || len(record.Artifacts) != 8 {
		return nil, errors.New("native acceptance does not match the bounded R2 affected/fixed diagnostic contract")
	}
	for name, passed := range record.Checks {
		if name == "" || !passed {
			return nil, fmt.Errorf("native R2 check failed: %q", name)
		}
	}
	root, err := filepath.EvalSymlinks(stageRoot)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool)
	for _, item := range record.Artifacts {
		abs, err := filepath.Abs(item.Path)
		if err != nil {
			return nil, err
		}
		resolved, err := filepath.EvalSymlinks(abs)
		if err != nil {
			return nil, fmt.Errorf("missing native evidence artifact: %w", err)
		}
		rel, err := filepath.Rel(root, resolved)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
			return nil, errors.New("native evidence artifact escapes the isolated demonstration directory")
		}
		if seen[resolved] {
			return nil, errors.New("duplicate native evidence artifact")
		}
		seen[resolved] = true
		b, err := os.ReadFile(resolved)
		if err != nil {
			return nil, err
		}
		hash := sha256.Sum256(b)
		if int64(len(b)) != item.Bytes || !strings.EqualFold(hex.EncodeToString(hash[:]), item.SHA256) {
			return nil, fmt.Errorf("native evidence SHA-256 or size mismatch: %s", filepath.Base(resolved))
		}
	}
	digest := sha256.Sum256(data)
	return &scanner.R2NativeLabEvidence{
		Status:               "verified_in_isolated_lab",
		Decision:             record.Decision,
		AffectedPHP:          record.AffectedPHP,
		FixedPHP:             record.FixedPHP,
		ChecksPassed:         14,
		ChecksTotal:          14,
		ArtifactsVerified:    8,
		ArtifactsTotal:       8,
		ManifestSHA256:       hex.EncodeToString(digest[:]),
		ObservedEffect:       "ASan heap-use-after-free in instrumented PHP 8.3.36; PHP 8.3.37 fixed control passed",
		TargetExploitability: "not_established",
		Reason:               "Independent tracked-allocator native lab: not evidence of a native fault in the scanned FPM container or of remote code execution.",
	}, nil
}

// runR2NativeLab copies the established P389 scripts into a new staging tree.
// The originals and their previously verified logs are never overwritten.
func runR2NativeLab(parent context.Context, scanOutput string) (*scanner.R2NativeLabEvidence, error) {
	result := &scanner.R2NativeLabEvidence{
		Status:               "inconclusive",
		AffectedPHP:          "8.3.36",
		FixedPHP:             "8.3.37",
		TargetExploitability: "not_established",
		Reason:               "R2 native laboratory run did not complete; no memory vulnerability is confirmed by this run.",
	}
	outputDir := filepath.Dir(scanOutput)
	if err := os.MkdirAll(outputDir, 0700); err != nil {
		return result, err
	}
	stageRoot, err := os.MkdirTemp(outputDir, "r2-native-lab-")
	if err != nil {
		return result, err
	}
	stageRoot, err = filepath.Abs(stageRoot)
	if err != nil {
		return result, err
	}
	result.EvidenceDirectory = stageRoot
	stage := filepath.Join(stageRoot, "lab", "p389-r2-native-uaf")
	if err := os.MkdirAll(stage, 0700); err != nil {
		return result, err
	}
	repoRoot, err := os.Getwd()
	if err != nil {
		return result, err
	}
	source := filepath.Join(repoRoot, "lab", "p389-r2-native-uaf")
	needed := []string{
		"Run-P389-R2-AbortCapture.ps1",
		"Run-P389-R2-FixedControl.ps1",
		"Finalize-P389-R2.ps1",
		"r2-tracked-abort-capture.sh",
		"r2-tracked-fixed-control.sh",
	}
	for _, name := range needed {
		content, err := os.ReadFile(filepath.Join(source, name))
		if err != nil {
			return result, fmt.Errorf("R2 lab source %s unavailable: %w", name, err)
		}
		if strings.HasSuffix(name, ".sh") {
			content = []byte(strings.ReplaceAll(string(content), "\r\n", "\n"))
		}
		if err := os.WriteFile(filepath.Join(stage, name), content, 0600); err != nil {
			return result, err
		}
	}
	for _, name := range []string{
		"Run-P389-R2-AbortCapture.ps1",
		"Run-P389-R2-FixedControl.ps1",
		"Finalize-P389-R2.ps1",
	} {
		args := []string{"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", filepath.Join(stage, name)}
		if name == "Finalize-P389-R2.ps1" {
			args = append(args, "-ProjectRoot", stageRoot)
		}
		ctx, cancel := context.WithTimeout(parent, 65*time.Second)
		cmd := exec.CommandContext(ctx, "powershell.exe", args...)
		output, runErr := cmd.CombinedOutput()
		cancel()
		logFile := filepath.Join(stageRoot, strings.TrimSuffix(name, ".ps1")+".log")
		if len(output) > 1<<20 {
			output = output[len(output)-(1<<20):]
		}
		if err := os.WriteFile(logFile, output, 0600); err != nil {
			return result, err
		}
		if runErr != nil {
			return result, fmt.Errorf("%s failed or timed out; inspect %s: %w", name, logFile, runErr)
		}
	}
	manifest := filepath.Join(stageRoot, "release", "p389-r2-native-uaf", "r2-native-uaf-acceptance.json")
	verified, err := verifyR2NativeAcceptance(stageRoot, manifest)
	if err != nil {
		return result, err
	}
	verified.EvidenceDirectory = stageRoot
	return verified, nil
}
