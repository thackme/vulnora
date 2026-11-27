# Vulnora v0.99.15 — Intelligence and risk review

Adds an advisory catalog snapshot to passive scans using a local catalog. Refresh less than 24 hours old is recent; older is stale; missing/invalid/future timestamps are unknown. Curated and non-rejected discovered counts are separate. Source references, confidence and unverified advisory prerequisites are retained in the unified evidence report. Existing advisory version matching and qualitative risk policy are unchanged; refresh recency is not proof of completeness, vendor fixes or vulnerability.

## Windows validation

```powershell
go test ./... -count=1
go vet ./...
go build -o vulnora.exe ./cmd/vulnora
.\vulnora.exe scan -u "http://127.0.0.1:8080/" -scope path -max-pages 5 -advisories intelligence/php-advisories.json -output runtime-v09915.json
$r = Get-Content runtime-v09915.json -Raw | ConvertFrom-Json
$r.advisory_catalog | ConvertTo-Json -Depth 5
.\vulnora.exe evidence-report -inputs runtime-v09915.json -output evidence-runtime-v09915.json -markdown evidence-runtime-v09915.md -html evidence-runtime-v09915.html
```

Inspect the catalog freshness row and advisory details in the output. Do not interpret recent discovery as an exhaustive vendor advisory review. No additional HTTP probing is introduced by the snapshot or aggregation.
