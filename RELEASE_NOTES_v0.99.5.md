# Vulnora v0.99.5 — Evidence consolidation

- Offline PowerShell consolidation script selects explicit known source reports, refuses missing reports unless explicitly allowed, and records included and missing files separately.
- All source-reported PHP advisory assessments are preserved for review, without promoting unknown or unassessed conditions to confirmed findings.
- Improved HTML report table column widths for print readability.
- New regression test for non-runtime advisory retention.
- No changes to active scanning, authentication, or verification operations.

## Windows validation

Run `go test ./... -count=1`, `go vet ./...`, and `go build -o vulnora.exe ./cmd/vulnora`.

Run `./Consolidate-VulnoraEvidence-v0995.ps1 -AllowMissing` from the project directory; review its manifest and supply missing original reports before claiming full coverage. Manual evidence is optional and must be explicitly provided. Only completed compatible source reports are accepted by the aggregator. Use `-AdditionalReports` to provide other compatible original report filenames, not existing aggregate summaries.

Open `evidence-consolidated-v0995.html` and print to PDF if needed. No new network requests are made.
