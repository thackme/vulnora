# Vulnora v0.99.36 — Final integration and requirements acceptance audit

This is an **acceptance review candidate**, not a stable v1.0.0 release.

## Scope
- Native Windows and Linux regression, vet, build, and offline JSON/Markdown/HTML report smoke test using `go run ./tools/releasecheck`.
- Strict offline evidence manifest/report reconciliation and SHA-256 verification of *each actual source byte stream* using `go run ./tools/finalacceptance`.
- Fail-closed checks on report generator version, duplicate/source filenames, missing manifest members, missing files, inconsistent summary metrics, and modified files.
- Machine-readable review of all nine C-DAC vulnerability areas and all six mandatory modules, preserving precise lab evidence boundaries.
- Explicit original-architecture review items: dynamic selection, conditional chaining and general application compatibility.
- No new vulnerability probes, no arbitrary exploitation, no source-content changes to original reports.

## Windows

From the existing Vulnora project root:

```powershell
.\Validate-VulnoraFinal-v09936.ps1
Get-Content .\final-acceptance-v09936.json -Raw | ConvertFrom-Json | Select-Object status,outstanding_acceptance
Start-Process .\evidence-consolidated-v09936.html
```

The script requires all 42 expected report files and refuses to overwrite existing output. Use a new `-OutputPrefix` to repeat.

## Linux

```bash
go run ./tools/releasecheck
go build -o vulnora ./cmd/vulnora
# Copy the 42 original JSON reports and regenerated v0.99.36 consolidated report/manifest from Windows into this working directory.
go run ./tools/finalacceptance -report evidence-consolidated-v09936.json -manifest evidence-consolidated-v09936-manifest.json -root . -output final-acceptance-linux-v09936.json
```

The native Linux smoke test is **separate** from verifying original reports transferred from Windows. A successful run on one platform does not substitute for the other.

## Interpretation
- `automated_checks_failed`: data integrity/release checks failed; stop.
- `review_required`: objective checks have passed, **but** acceptance and mentor scope signoff are outstanding.
- No automatic `approved` outcome exists. This tool cannot grant mentor approval or claim all PHP vulnerabilities are detectable.

The mentor brief explicitly says some weaknesses require source access or controlled lab work and cannot be confirmed remotely. Do not interpret observations as vulnerabilities.
