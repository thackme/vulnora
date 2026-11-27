# Vulnora v0.30: Controlled PHP File Read and Path Traversal Verification

## Scope
This release starts the vulnerability-focused roadmap. It reuses the existing
`http.get`, `http.parameter_replace`, `response.compare` and `verify.canary`
operations for both LFI and a two-level directory traversal test outside the PHP document root.
No new operation or exploit payload library is needed.

## Change
- New scanner-supplied binding `@traversal_canary` forms `../../` plus the
  independently validated `-fi-canary` basename. It cannot be supplied as a
  free-form path in CLI configuration.
- `examples/php-file-read/` contains independent LFI and controlled traversal
  workflows, each with distinct verification capabilities under one semantic vulnerability ID.
- `lab/fi-secure/` is a secure comparison endpoint using an explicit allowlist.
- The lab-owned canary exists at both `lab/fi/canary.txt` and `canary.txt` (outside document root `lab/`)
  for demonstrating the two distinct paths with the same opt-in marker.

## Local test
In PowerShell window 1:

```powershell
php -S 127.0.0.1:8080 -t lab
```

In PowerShell window 2:

```powershell
.\vulnora.exe scan -u http://127.0.0.1:8080/fi/ `
  -scope path -active -auto-probes=false `
  -fi-canary canary.txt -fi-marker VULNORA_CANARY_SAFE_2026_ABC `
  -workflows examples/php-file-read -output php-file-read.json
```

Expected: one consolidated confirmed file-path-control finding, with two
detection sources and two verified capabilities: controlled local include
and controlled reading of a canary outside the document root. This does
not establish access to arbitrary system files or code execution.

Negative control:

```powershell
.\vulnora.exe scan -u http://127.0.0.1:8080/fi-secure/ `
  -scope path -active -auto-probes=false `
  -fi-canary canary.txt -fi-marker VULNORA_CANARY_SAFE_2026_ABC `
  -workflows examples/php-file-read -output php-file-read-secure.json
```

Expected: zero confirmed file read or traversal findings.

All requests must target a PHP lab you own or are explicitly permitted to test.
The marker and canary are lab-only; do not deploy the vulnerable lab publicly.
