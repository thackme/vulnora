# Vulnora v0.76: Evidence reliability and observational verification contracts

## Changes

- Extends the existing bounded three-request `request-get-compare` operation without changing command flags or its GET-only, private-lab and explicit-approval restrictions.
- Adds `verification` to GET comparison JSON results, with machine-readable `kind`, `outcome`, five evidence requirements and a non-vulnerability-confirmation note.
- Reports HTTP non-2xx assessment responses as `inconclusive`, rather than treating differences in error pages as reliable behavior.
- Treats recognized non-text response media types as outside this semantic-comparison contract.
- Distinguishes stable no-difference responses (`no_difference_observed`) from stable input-dependent differences (`behavior_observed`), without claiming a security vulnerability.
- Includes response `content_type` in each bounded evidence record.
- Adds regression tests for HTTP error responses and stable, unchanged responses.

## Limitations

- `behavior_observed` means only that a stable, input-dependent response difference was measured; **it does not verify XSS, SQL injection or any vulnerability**.
- This version does not implement HTML context classification, browser execution, authentication validation, POST submissions, response-body export, redirect following, or vulnerability-specific confirmations.
- Content normalization remains whitespace-based. Dynamic pages with non-repeatable raw bodies are inconclusive, even when differences may be benign.
- Missing Content-Type is considered unspecified, not a guarantee of textual content.
- Request comparison still uses precisely three GET assessment requests after the read-only live form recheck.

## Windows test

```powershell
.\vulnora.exe request-get-compare -templates .\templates-v073.json -form-id form_cd82afed6f63934c -baseline hello -changed world -authorize-lab -active -output .\compare-v076.json
Get-Content .\compare-v076.json
```

For the previously tested PHP fixture, look for `decision: comparison_observed`, `verification.outcome: behavior_observed`, `assessment_requests: 3`, and all five contract requirements marked `met: true`.

## Build validation

- `go test ./...`: passed
- `go vet ./...`: passed
- Windows amd64 CGO-disabled cross-compilation: passed
- Windows runtime testing against the user's PHP application: pending
