# Vulnora v0.91: PHP Advisory Intelligence Foundation

## What was added

- Opt-in `scan -advisories intelligence/php-advisories.json` local PHP advisory correlation, no extra network requests.
- `advisory-check -php-version VERSION [-advisories FILE] [-output FILE]` offline version applicability evaluation.
- Structured and validated `intelligence/php-advisories.json` with curated PHP2Shell CVE-2026-109618 and CVE-2026-109619. Each record carries fix thresholds, prerequisites, references and remediation.
- Report `advisory_assessments[]` with version status, exposure status, source, confidence and unverified prerequisites.
- Conservative classification: `upstream_affected_range` yields only `potential`, never confirmed RCE. Unknown PHP branches or patch versions yield `not_assessed`. Versions at or above upstream fix yield `not_demonstrated`, not a claim of system security.
- Read-only version comparison runs after scanning using existing PHP technology evidence; preserves workflow and request-budget behavior.

## Example commands (Windows PowerShell)

Offline: ` .\vulnora.exe advisory-check -php-version 8.2.12 -advisories .\intelligence\php-advisories.json -output .\advisory-offline.json `

Lab scan:

```powershell
.\vulnora.exe scan `
  -u "http://192.168.189.133/mutillidae/index.php?page=user-info.php" `
  -scope path -max-pages 1 -max-requests 8 `
  -session-cookie-env VULNORA_MUTILLIDAE_COOKIE `
  -session-verify-url "http://192.168.189.133/mutillidae/" `
  -session-verify-marker "Logged In Admin" `
  -auto-probes=false `
  -advisories .\intelligence\php-advisories.json `
  -output .\mutillidae-advisories-v091.json
```

View: `$r = Get-Content .\mutillidae-advisories-v091.json -Raw | ConvertFrom-Json; $r.advisory_assessments | Format-List`

## Scope and limitations

- This release is a **foundation** for advisory intelligence, not an implementation of active PHP2Shell verification. It never sends memory-corruption, out-of-memory, multipart, or CGI-argument exploit probes.
- Advisory correlation is an opt-in, read-only post-crawl step. The existing YAML/JSON workflow engine is unchanged. Converting advisory predicates into composable registered workflow operations is planned for the next integration step. No claims are made that the new records are directly executable as YAML workflow steps.
- The bundled advisory database is a dated snapshot. It **does not automatically update**; periodic verified ingestion and vendor-backport awareness are planned.
- PHP version response headers can be spoofed, hidden, or inaccurate. Vendors may backport fixes without changing upstream version numbers. Version mismatch is **not** a confirmed vulnerability.
- Branches outside 8.2 through 8.5 are deliberately `not_assessed` pending per-vendor rules; unknown is not the same as unaffected.
- All v0.90 safety checks and workflow execution behavior are retained.

## Research references (verified November 11, 2026)

- https://www.php.net/archive/2026.php
- https://github.com/advisories/GHSA-w8hw-w9fx-j79w
- https://github.com/advisories/GHSA-6wmf-4rv5-p3rp
- https://www.cyber.gc.ca/en/alerts-advisories/al26-026-critical-vulnerabilities-impacting-php-cve-2026-109618-cve-2026-109619
