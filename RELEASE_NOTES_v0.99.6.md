# Vulnora v0.99.6 — Release readiness

Reporting-only update. Adds source observation retention, an expanded 34-report consolidation checklist, bounded upload effect description, risk review labels and a C-DAC release gate checklist. Existing active operations are unchanged. The risk review label is not an independent severity score.

Windows validation: `go test ./... -count=1`, `go vet ./...`, `go build -o vulnora.exe ./cmd/vulnora`, then `./Consolidate-VulnoraEvidence-v0996.ps1 -AllowMissing`. Inspect the manifest, HTML and original reports. No target requests are made during aggregation.
