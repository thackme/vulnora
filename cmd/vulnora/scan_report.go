package main

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/thackme/vulnora/internal/assessment"
)

// scanEvidencePaths contains the three formatted reports generated beside raw scan JSON.
type scanEvidencePaths struct {
	JSON     string
	Markdown string
	HTML     string
}

// scanEvidenceOutputPaths keeps the raw scan intact and uses predictable sibling filenames.
func scanEvidenceOutputPaths(scanJSON string) scanEvidencePaths {
	base := strings.TrimSuffix(scanJSON, filepath.Ext(scanJSON))
	return scanEvidencePaths{
		JSON:     base + "-summary.json",
		Markdown: base + "-summary.md",
		HTML:     base + "-summary.html",
	}
}

// generateScanEvidenceReport uses the same offline pipeline as evidence-report.
// It performs no HTTP requests and never replaces the original scan evidence.
func generateScanEvidenceReport(scanJSON string) (scanEvidencePaths, error) {
	paths := scanEvidenceOutputPaths(scanJSON)
	if err := validateEvidenceReportPaths([]string{scanJSON}, "", paths.JSON, paths.Markdown, paths.HTML); err != nil {
		return paths, err
	}
	report, err := assessment.BuildUnifiedReportWithOptions([]string{scanJSON}, "", assessment.UnifiedReportOptions{AllowPartial: true})
	if err != nil {
		return paths, fmt.Errorf("build offline summary: %w", err)
	}
	if err := writeJSON(paths.JSON, report); err != nil {
		return paths, fmt.Errorf("write summary JSON: %w", err)
	}
	if err := assessment.WriteMarkdown(paths.Markdown, report); err != nil {
		return paths, fmt.Errorf("write summary Markdown: %w", err)
	}
	if err := assessment.WriteHTML(paths.HTML, report); err != nil {
		return paths, fmt.Errorf("write summary HTML: %w", err)
	}
	return paths, nil
}
