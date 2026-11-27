# Vulnora v0.92: Declarative PHP advisory applicability workflows

This is a compatibility-preserving extension of the v0.91.2 scanner and operator registry.

## Implemented
- Registered `advisory.upstream_affected` in the existing Go operation registry.
- YAML and JSON workflow examples select individual CVEs by identifier. They execute **after** technology fingerprinting and advisory correlation; no additional HTTP requests are issued.
- Workflow definitions are limited to a single observation step, with no request paths, input bindings, active payloads, or `confirmed` status.
- Results are recorded in `observations[]` as `observed`, alongside the existing detailed `advisory_assessments[]` records. Neither field confirms exploitability.
- CVE not found in the loaded database is an explicit workflow error; missing database skips the advisory workflows.
- Added regression tests covering affected, fixed, unknown PHP versions, missing database, operation registration, and workflow safety validation.

## Limitations
- This feature checks upstream PHP version-range applicability only, not PHP runtime memory safety, actual exploitation prerequisites, CGI mode, vendor backports, or confirmed RCE.
- Advisory updates are still curated/manual; automatic feeds are not yet implemented.
- The scanner's existing timeout default is unchanged; the user's Mutillidae VM was verified to need `-timeout 15s`.

## Windows validation (authenticated Mutillidae lab)
```powershell
.\vulnora.exe scan `
  -u "http://192.168.28.130/mutillidae/index.php?page=user-info.php" `
  -scope path -max-pages 1 -max-requests 8 -timeout 15s `
  -session-cookie-env VULNORA_MUTILLIDAE_COOKIE `
  -session-verify-url "http://192.168.28.130/mutillidae/" `
  -session-verify-marker "Logged In Admin" `
  -auto-probes=false `
  -advisories .\intelligence\php-advisories.json `
  -workflows .\workflows `
  -workflow-ids php2shell-memory-advisory,php2shell-stale-state-advisory `
  -output .\mutillidae-v092.json
```
Inspect:
```powershell
$r = Get-Content .\mutillidae-v092.json -Raw | ConvertFrom-Json
$r.status
$r.auth_status
$r.advisory_assessments | Format-Table id, observed_version, version_status, exposure_status
$r.observations | Format-Table rule_id, status, evidence
$r.stats
```
No need to share PHPSESSID. Use a valid cookie only in your local PowerShell environment variable.
