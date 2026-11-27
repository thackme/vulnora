# DVWA v0.84 Windows Validation

Run these in Windows PowerShell from the extracted `vulnora` directory on the assessment machine. Target only your explicitly authorized, isolated DVWA lab.

## 1. Prepare a NEW session

Log into DVWA in the browser and set security to **Low**. Copy the new `PHPSESSID` value locally. **Do not paste the session ID into chat or screenshots.**

```powershell
$secure = Read-Host 'DVWA PHPSESSID' -AsSecureString
$sessionId = [System.Net.NetworkCredential]::new('', $secure).Password
$env:VULNORA_SESSION_COOKIE = "PHPSESSID=$sessionId; security=low"
Remove-Variable secure, sessionId
```

## 2. Test Low

```powershell
.\vulnora.exe dvwa-sql-compare -u http://192.168.189.128/dvwa/ -expected-security low -cookie-env VULNORA_SESSION_COOKIE -authorize-lab -active -output .\dvwa-low-v084.json
Get-Content .\dvwa-low-v084.json
```

Expected from the user's earlier observations (not a guarantee): counts `[1,1,0,0]`, `assessment: observed`.

## 3. Test High independently

Set DVWA security to High in the browser, obtain a new valid session cookie if necessary, then in the same PowerShell console:

```powershell
$secure = Read-Host 'DVWA PHPSESSID' -AsSecureString
$sessionId = [System.Net.NetworkCredential]::new('', $secure).Password
$env:VULNORA_SESSION_COOKIE = "PHPSESSID=$sessionId; security=high"
Remove-Variable secure, sessionId
.\vulnora.exe dvwa-sql-compare -u http://192.168.189.128/dvwa/ -expected-security high -cookie-env VULNORA_SESSION_COOKIE -authorize-lab -active -output .\dvwa-high-v084.json
Get-Content .\dvwa-high-v084.json
```

Expected from the user's earlier manual observations: counts `[1,0,0,0]`, `assessment: not_demonstrated`. This does not mean DVWA High is secure against SQLi in general.

## 4. Clear sensitive environment variable

```powershell
Remove-Item Env:\VULNORA_SESSION_COOKIE
```

## Report interpretation
- `authenticated_verified` + both `security_verified_*: true`: the app setting was confirmed before and after controls.
- `observed`: boolean relationship consistent with SQLi, but **not** a confirmed exploitation finding.
- `not_demonstrated`: this **particular** strategy failed to establish the relationship; not proof of immunity.
- `inconclusive` / `not_assessed`: missing prerequisites, unexpected response, or verification failure; never count as a negative finding.
- `findings: []`: deliberately no confirmed exploitability claim.

The tool uses seven GETs when successful, does not modify account data, and does not send session cookies to any host outside the explicit private target.
