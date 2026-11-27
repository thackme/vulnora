package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/YOUR_USERNAME/php-assessment/internal/assessment"
	"github.com/YOUR_USERNAME/php-assessment/internal/scanner"
)

func TestScanEvidenceOutputPaths(t *testing.T) {
	p := scanEvidenceOutputPaths(filepath.Join("demo-results", "01-lab-full-scan.json"))
	for _, want := range []string{"01-lab-full-scan-summary.json", "01-lab-full-scan-summary.md", "01-lab-full-scan-summary.html"} {
		var got string
		switch filepath.Ext(want) {
		case ".json":
			got = p.JSON
		case ".md":
			got = p.Markdown
		default:
			got = p.HTML
		}
		if filepath.Base(got) != want {
			t.Fatalf("expected %q, got %q", want, got)
		}
	}
}

func TestGenerateScanEvidenceReport(t *testing.T) {
	source := filepath.Join(t.TempDir(), "lab-scan.json")
	if err := scanner.WriteJSON(source, scanner.Report{
		Target: "http://127.0.0.1:8080/",
		Status: "completed",
		Scope: "path",
		AuthStatus: "anonymous",
	}); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	paths, err := generateScanEvidenceReport(source)
	if err != nil {
		t.Fatal(err)
	}
	var summary assessment.UnifiedReport
	content, err := os.ReadFile(paths.JSON)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(content, &summary); err != nil {
		t.Fatal(err)
	}
	if len(summary.Sources) != 1 || summary.Sources[0].Target != "http://127.0.0.1:8080/" {
		t.Fatalf("unexpected source attribution: %+v", summary.Sources)
	}
	if summary.Mode != "offline_aggregation_no_network" {
		t.Fatalf("unexpected report mode: %q", summary.Mode)
	}
	markdown, err := os.ReadFile(paths.Markdown)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(markdown), "Vulnora: Unified PHP Assessment Evidence Summary") {
		t.Fatal("Markdown evidence summary not generated")
	}
	html, err := os.ReadFile(paths.HTML)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(html), "<!doctype html>") || !strings.Contains(string(html), "Vulnora") {
		t.Fatal("HTML evidence summary not generated")
	}
	preserved, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(original, preserved) {
		t.Fatal("report generation modified the original scan evidence")
	}
}

func TestGenerateScanEvidenceReportRejectsIncomplete(t *testing.T) {
	source := filepath.Join(t.TempDir(), "incomplete-scan.json")
	if err := scanner.WriteJSON(source, scanner.Report{
		Target: "http://127.0.0.1:8080/",
		Status: "incomplete",
	}); err != nil {
		t.Fatal(err)
	}
	paths, err := generateScanEvidenceReport(source)
	if err == nil {
		t.Fatal("incomplete scan must not generate a completed evidence report")
	}
	for _, path := range []string{paths.JSON, paths.Markdown, paths.HTML} {
		if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
			t.Fatalf("unexpected formatted output %q: %v", path, statErr)
		}
	}
}
