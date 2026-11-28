// releasecheck runs native build and offline reporting acceptance checks.
package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"github.com/YOUR_USERNAME/php-assessment/internal/assessment"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

func run(name string, args ...string) error {
	fmt.Printf("Running %s %s\n", name, strings.Join(args, " "))
	cmd := exec.Command(name, args...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}

func check() error {
	if _, err := os.Stat("go.mod"); err != nil {
		return fmt.Errorf("run from the Vulnora project root: %w", err)
	}
	if runtime.GOOS != "windows" && runtime.GOOS != "linux" {
		return fmt.Errorf("acceptance supports Windows and Linux")
	}
	platform, err := exec.Command("go", "env", "GOOS", "GOARCH", "GOHOSTOS", "GOHOSTARCH").Output()
	if err != nil {
		return err
	}
	fields := strings.Fields(string(platform))
	if len(fields) != 4 || fields[0] != runtime.GOOS || fields[1] != runtime.GOARCH || fields[2] != fields[0] || fields[3] != fields[1] {
		return fmt.Errorf("native toolchain required; got %q", platform)
	}
	for _, args := range [][]string{{"test", "./...", "-count=1"}, {"vet", "./..."}} {
		if err := run("go", args...); err != nil {
			return err
		}
	}
	dir, err := os.MkdirTemp(".", "acceptance-v"+strings.ReplaceAll(assessment.ReportGeneratorVersion, ".", "")+"-")
	if err != nil {
		return err
	}
	dir, err = filepath.Abs(dir)
	if err != nil {
		return err
	}
	fmt.Println("Acceptance artifacts:", dir)
	name := "vulnora"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	binary := filepath.Join(dir, name)
	if err = run("go", "build", "-o", binary, "./cmd/vulnora"); err != nil {
		return err
	}
	input := filepath.Join(dir, "synthetic source.json")
	data := []byte(`{"target":"http://127.0.0.1/","status":"completed","findings":[]}`)
	if err = os.WriteFile(input, data, 0600); err != nil {
		return err
	}
	jsonPath := filepath.Join(dir, "report.json")
	mdPath := filepath.Join(dir, "report.md")
	htmlPath := filepath.Join(dir, "report.html")
	if err = run(binary, "evidence-report", "-inputs", input, "-output", jsonPath, "-markdown", mdPath, "-html", htmlPath); err != nil {
		return err
	}
	var report struct {
		Version string `json:"generator_version"`
		Mode    string `json:"mode"`
		Sources []struct {
			SHA256 string `json:"sha256"`
		} `json:"sources"`
		Summary map[string]int `json:"summary"`
	}
	b, err := os.ReadFile(jsonPath)
	if err != nil {
		return err
	}
	if err = json.Unmarshal(b, &report); err != nil {
		return err
	}
	if report.Version != assessment.ReportGeneratorVersion || report.Mode != "offline_aggregation_no_network" || len(report.Sources) != 1 || report.Summary["sources"] != 1 || report.Summary["confirmed_findings"] != 0 || report.Sources[0].SHA256 != fmt.Sprintf("%x", sha256.Sum256(data)) {
		return fmt.Errorf("offline smoke report integrity check failed")
	}
	for _, p := range []string{mdPath, htmlPath} {
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if !strings.Contains(string(b), assessment.ReportGeneratorVersion) || !strings.Contains(string(b), report.Sources[0].SHA256) {
			return fmt.Errorf("report version or hash missing: %s", p)
		}
	}
	result := map[string]string{"version": assessment.ReportGeneratorVersion, "platform": runtime.GOOS, "architecture": runtime.GOARCH, "status": "passed", "scope": "native tests, vet, build, offline synthetic report smoke test"}
	resultBytes, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(dir, "acceptance.json"), resultBytes, 0600); err != nil {
		return err
	}
	fmt.Println(string(resultBytes))
	return nil
}

func main() {
	if err := check(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
