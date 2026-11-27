# P389 M2 PHP upstream release provenance guard

Apply the `tools/advisoryaudit` directory contents into your existing project, preserving paths. The patch does not touch your catalog, workflows, existing Docker images, PHP lab or assessment report.

## Focused verification (PowerShell project root)

```powershell
go test ./tools/advisoryaudit -count=1
go run ./tools/advisoryaudit -php-versions 8.3.36,8.3.37,8.5.12,8.5.13 -output p389-m2-upstream-audit.json
```

Three curated CVEs are reconciled against PHP's official release boundaries, checked on 2026-11-27, with official source URLs preserved in each JSON output row. Any missing/modified curated fixed-release boundary fails closed. This audit does NOT fetch or cryptographically verify vendor patches, local PHP binary contents, external CVE-data freshness, or actual exploitation; those remain unverified. The upstream fix review is not a substitute for live-target acceptance.
