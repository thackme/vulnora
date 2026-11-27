# Vulnora v0.44: Unified Target-Aware PHP Verification

## Changes
- Adds new, separate `php-lab-unified-verification` and `php-lab-unified-verification-secure` profiles, preserving existing v0.43 profiles unchanged.
- Combines three opt-in GET-parameter workflows: controlled file-read canary (`page`), read-only SQL boolean verification (`item`), and harmless encoded reflection (`search`).
- Adds local `reflection.php` fixtures for both approved PHP assessment applications. Both use `htmlspecialchars` and neither should be reported as XSS.
- Corrects SQL injection finding evidence: verified read-only SQL true/false differential rather than an unrelated reflected marker or XSS claim.
- Adds `profile.coverage_summary`, counting confirmed, observed, potential, no_match, not_applicable, not_assessed, inconclusive, verified_chains, and other separately. This is check coverage, **not** a security score or count of unique vulnerabilities.
- Adds regression tests for all three categories, positive and secure controls, and coverage summary semantics.

## Requirements and boundaries
- Profiles remain localhost-only and require `-active` for active workflow checks.
- The file-read fixture uses a lab-owned benign canary, not sensitive files.
- SQL proof is constrained to known benign SQLite records and predefined read-only boolean expressions. PDO SQLite is required for a complete positive/negative PHP test.
- Reflection is an **observation**, even for secure output-encoded pages, not proof of XSS.
- Existing `active_requests`, `workflow_requests`, and `workflow_http_gets` remain distinct counters; `workflow_requests` also includes baseline and verification requests as defined by the original scanner, and should not be summed with the other counters.
- Profile discovery criteria use exact approved endpoint path suffixes and parameters. This release does not automatically assess arbitrary websites or support unrestricted exploitation.

## Windows tests

Start the PHP lab:

```powershell
php -S 127.0.0.1:8080 -t lab
```

Run the vulnerable unified profile:

```powershell
.\vulnora.exe scan -u http://127.0.0.1:8080/verification/ `
  -scope path -active -auto-probes=false `
  -fi-canary canary.txt -fi-marker VULNORA_CANARY_SAFE_2026_ABC `
  -profile profiles/php-lab-unified-verification.json `
  -output unified-verification.json
```

Run the secure unified profile:

```powershell
.\vulnora.exe scan -u http://127.0.0.1:8080/verification-secure/ `
  -scope path -active -auto-probes=false `
  -fi-canary canary.txt -fi-marker VULNORA_CANARY_SAFE_2026_ABC `
  -profile profiles/php-lab-unified-verification-secure.json `
  -output unified-verification-secure.json
```

Expected when PDO SQLite is present: vulnerable profile: 2 confirmed findings + 1 benign reflection observation; secure profile: zero confirmed findings, 2 no_match checks, and 1 benign reflection observation. Without PDO SQLite, SQL is inconclusive and scan status may be partial.

## Validation
- Full Go test suite and `go vet` passed.
- Mock HTTP tests verified all three categories against positive and negative cases.
- PHP syntax checks passed.
- Local PHP HTTP fixture checks passed for file-read and reflection. PDO SQLite is not installed in this Linux container, so full SQL-backed PHP integration is pending Windows validation.
