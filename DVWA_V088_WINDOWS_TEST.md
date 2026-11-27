# Vulnora v0.88: DVWA POST Command Interpretation Validation

This is a bounded private-lab DVWA test, not a general command-injection scanner.

## Preparation

Use a fresh, locally held authenticated DVWA PHP session. Verify the DVWA IP and keep it off the public Internet. **Never paste your session ID into reports or conversations.**

PowerShell:

```powershell
$secure = Read-Host 'DVWA PHPSESSID' -AsSecureString
$sessionId = [System.Net.NetworkCredential]::new('', $secure).Password
$env:VULNORA_SESSION_COOKIE = "PHPSESSID=$sessionId; security=low"
Remove-Variable secure, sessionId
```

## Low security

```powershell
.\vulnora.exe dvwa-command-post `
  -u http://192.168.189.128/dvwa/ `
  -expected-security low `
  -cookie-env VULNORA_SESSION_COOKIE `
  -authorize-lab -active `
  -output .\dvwa-command-low-v088.json
Get-Content .\dvwa-command-low-v088.json
```

## High security

Repeat the protected session prompt, this time setting `security=high` and using a fresh PHPSESSID if appropriate. Then:

```powershell
.\vulnora.exe dvwa-command-post `
  -u http://192.168.189.128/dvwa/ `
  -expected-security high `
  -cookie-env VULNORA_SESSION_COOKIE `
  -authorize-lab -active `
  -output .\dvwa-command-high-v088.json
Get-Content .\dvwa-command-high-v088.json
Remove-Item Env:\VULNORA_SESSION_COOKIE
```

## Evidence interpretation

- 7 maximum HTTP requests per run: authenticated security preflight, command form discovery, four bounded POST probes (baseline, two harmless echo controls, baseline repeat), and security postflight.
- The report distinguishes `confirmed_lab_post_command_interpretation`, `not_demonstrated`, and `inconclusive`/`not_assessed` with reasons.
- The two fixed probe patterns use shell command separators and a randomized echo marker, **not** destructive commands, callbacks, file writes or data access.
- Successful confirmation requires both markers as separate complete lines in the server's `<pre>` command-output section and stable baseline HTTP status. Marker occurrence in echoed HTML input alone is not confirmation.
- A High result is not presumed safe or vulnerable; the actual evidence controls the classification.
- The command does not modify the existing general-purpose workflow engine and makes no claim of broad PHP-target portability.
