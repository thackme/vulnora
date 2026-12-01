# Vulnora V1 — reproducible authorized PHP lab demonstration

The maintained repository branch is **main**. Run these commands from the repository root. The bundled PHP training lab must be bound to loopback only; never expose it to a LAN or the Internet.

## 1. Build and verify

```powershell
git switch main
git pull --ff-only origin main
go test ./... -count=1
go build -o vulnora.exe ./cmd/vulnora
```

A clean build does not replace the regression suite. If either command fails, retain the failure output rather than describing the build as accepted.

## 2. Start the authorized PHP laboratory

In a separate terminal:

```powershell
& "C:\php\php.exe" -S 127.0.0.1:8080 -t .\lab
```

Confirm `http://127.0.0.1:8080/` serves the local PHP lab. Leave the terminal running.

## 3. Clear disposable R3 proof artifacts before each demonstration

Stop the PHP lab before reset when possible:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\lab-tools\Reset-R3Lab.ps1 -LabRoot .\lab -WhatIf
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\lab-tools\Reset-R3Lab.ps1 -LabRoot .\lab
```

After restarting the lab, both the retrieval and execution baseline endpoints must return **404**:

```powershell
curl.exe -s -o NUL -w "%{http_code}`n" http://127.0.0.1:8080/r3-proof.php
curl.exe -s -o NUL -w "%{http_code}`n" http://127.0.0.1:8080/upload-vulnerable/received/vulnora-r3-exec.php
```

Do not run the R3 proof as a fresh confirmation if old marker files are still served.

## 4. Run the complete approved 8080 scan

```powershell
$env:VULNORA_R8_AUTHZ_APPROVED = "YES"
$env:VULNORA_R8_LIFECYCLE_APPROVED = "YES"

.\vulnora.exe scan `
  -u http://127.0.0.1:8080/ `
  -scope path `
  -workflows .\workflows `
  -advisories .\intelligence\php-advisories.json `
  -r3-control-file .\config\r3\loopback-8080.json `
  -active -authorize-lab `
  -fi-canary r1-fi-canary.txt `
  -fi-marker VULNORA_R1_PAIRED_CANARY_2026_65 `
  -max-pages 60 -max-requests 240 -max-active-requests 100 `
  -timeout 10s `
  -output .\Evidence\full-auto-local.json
```

This combines ordinary installed workflows and the source-attested R7 proof restricted to the exact 8080 fixture. R3 and R8 still require their explicit approvals. Evidence is generated as raw JSON plus summary JSON/Markdown/HTML.

## 5. Review proof outcomes, not finding counts

```powershell
$r = Get-Content .\Evidence\full-auto-local.json -Raw | ConvertFrom-Json
$r.r7_traversal_lab | Format-List *
$r.parameter_assessments | Where-Object { $_.workflow -match 'r3|r6|r7' } |
  Select-Object workflow, parameter, outcome, reason | Format-Table -Wrap
$r.findings | Select-Object rule_id, name, status, cwe, owasp | Format-Table -Wrap
start .\Evidence\full-auto-local-summary.html
```

Document demonstrated bounds accurately:
- R1: fixed local file-inclusion canary
- R2: version/advisory assessment and separate CGI/FPM/native evidence; no general runtime CVE exploitation claim
- R3: approved inert upload policy and fixed harmless PHP marker execution
- R4: harmless deserialization object effect, not a gadget-chain exploit
- R5: bounded local command interpretation, not unrestricted command execution
- R6: fixed source-attested read-only SQLite differential, not a database dump
- R7: distinct harmless outside-document-root canary, source attestation, two repetitions and secure negative control
- R8: controlled lab cross-account authorization behavior, not real account access
- R9: PHP configuration information disclosure

For independent controls and fresh disposable server runs, see `lab/vulnora-validation/verify_lab.py` and `lab/vulnora-validation/scan_lab.py`. For real PHP-CGI/FPM scoped compatibility, use the separate R2 fixtures and report the limitations.

**Release gate:** a successful demonstration does not certify all 31 requirements or substitute for mentor acceptance. This guide intentionally does not reference a missing frozen binary or obsolete release archive.
