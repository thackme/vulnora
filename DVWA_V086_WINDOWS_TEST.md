# DVWA v0.86 Windows validation

Use the updated `vulnora.exe` from this archive, not a previous release. The target is the isolated DVWA installation at `192.168.189.128`.

## Low security

In PowerShell, obtain a **fresh private session ID**. Do not paste it into chat, logs, command lines, or screenshots.

```powershell
$secure = Read-Host "DVWA PHPSESSID" -AsSecureString
$sessionId = [System.Net.NetworkCredential]::new("", $secure).Password
$env:VULNORA_SESSION_COOKIE = "PHPSESSID=$sessionId; security=low"
Remove-Variable secure, sessionId

.\vulnora.exe dvwa-xss-reflect `
  -u http://192.168.189.128/dvwa/ `
  -expected-security low `
  -cookie-env VULNORA_SESSION_COOKIE `
  -authorize-lab -active `
  -output .\dvwa-xss-low-v086.json

Get-Content .\dvwa-xss-low-v086.json
```

## High security

Supply an authenticated session and change the cookie security level. The scanner independently verifies the effective setting before and after testing.

```powershell
$secure = Read-Host "DVWA PHPSESSID" -AsSecureString
$sessionId = [System.Net.NetworkCredential]::new("", $secure).Password
$env:VULNORA_SESSION_COOKIE = "PHPSESSID=$sessionId; security=high"
Remove-Variable secure, sessionId

.\vulnora.exe dvwa-xss-reflect `
  -u http://192.168.189.128/dvwa/ `
  -expected-security high `
  -cookie-env VULNORA_SESSION_COOKIE `
  -authorize-lab -active `
  -output .\dvwa-xss-high-v086.json

Get-Content .\dvwa-xss-high-v086.json
Remove-Item Env:\VULNORA_SESSION_COOKIE
```

## Interpret the results

- At Low, the lab may produce `raw_html_reflection_observed` with a `Reflected HTML injection` finding. This is **not browser-confirmed XSS**.
- At High, the lab may produce `not_demonstrated` with no findings for these exact inert probes. This does **not prove XSS is impossible**.
- If `status` is `not_assessed` or `assessment` is `inconclusive`, read `reason` first and do not treat the run as a pass.
- If findings differ, keep the report and investigate before changing detection logic.

Next gate: independently verify browser DOM context and harmless JavaScript execution in the authorized test application before reporting a confirmed XSS vulnerability.
