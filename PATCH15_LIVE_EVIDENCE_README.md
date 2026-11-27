# Vulnora v0.99.48 — Patch 15: Live evidence reconciliation

## Installation
Copy these files into the existing project, preserving paths:
- `tools/v09948full/main.go` (updated)
- `tools/v09948full/live.go` (new)
- `tools/v09948full/live_test.go` (new)

Do not replace your `release/v09948-deployments.json` or original scan reports. This incremental patch expects the existing deployment manifest and bundle in the repository root.

## Validation
```powershell
go test ./tools/v09948full -count=1
go vet ./tools/v09948full

go run ./tools/v09948full `
  -deployments release/v09948-deployments.json `
  -output v09948-full-review-live-p15.json

$r = Get-Content .\v09948-full-review-live-p15.json -Raw | ConvertFrom-Json
$r.deployments | Format-List *
$r.areas | Where-Object { $_.id -in @('R2','R9') } | ForEach-Object { $_.id; $_.live_evidence | Select-Object file,workflow_id,evidence_kind,outcome }
$r.live_evidence_verified
```

## Behavior and limits
- Recursively SHA-256 validates every report referenced by an existing deployment evidence bundle; rejects tampering, unsafe paths, duplicates, bad status/target/scope and malformed JSON.
- Uses a conservative allowlist for mapping scanner workflow identifiers to R1-R9 areas. Unmapped definitions are not automatically attributed to arbitrary requirements.
- Preserves original historical aggregates, scope contract and `review_required` decision. Live records appear under `areas[].live_evidence`; outcome classes are not upgraded or coalesced into historical confirmed counters.
- A workflow outcome `result_observed` or a CGI HTTP 500 is not a confirmed vulnerability. Public PHPinfo `confirmed` is retained only when explicitly present in scanner finding data.
- The current manifest lists one Windows XAMPP deployment (R2 and R9 only). This is not a distinct second PHP runtime, nor independent approval.
- The code does not verify the underlying scan actually occurred, independently verify authorization, or cryptographically authenticate the scanner/report producer. Hashes only bind the supplied files to the manifest.
- The source-only upload did not include `evidence-consolidated-v09936.json` or several fixture directories, so full project verification must be done on the user's complete repository.
