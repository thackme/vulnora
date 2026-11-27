# Vulnora v0.85: Windows DVWA Lab Validation

## Preparation
Run from the extracted `vulnora` folder. Use an authorized DVWA instance at `http://192.168.189.128/dvwa/` (replace this address with your own private lab address). Login in the browser with a fresh PHP session. Do not put the session ID in a chat, screenshot or CLI flag.

### DVWA Low
```powershell
$secure = Read-Host "DVWA PHPSESSID" -AsSecureString
$sessionId = [System.Net.NetworkCredential]::new("", $secure).Password
$env:VULNORA_SESSION_COOKIE = "PHPSESSID=$sessionId; security=low"
Remove-Variable secure, sessionId

.\vulnora.exe dvwa-sql-confirm `
  -u http://192.168.189.128/dvwa/ `
  -expected-security low `
  -cookie-env VULNORA_SESSION_COOKIE `
  -authorize-lab -active `
  -output .\dvwa-low-v085.json
Get-Content .\dvwa-low-v085.json
```
Expected from the previous DVWA Low observations, subject to actual testing: two rounds with record counts `[1,1,0,0]`, verified security before/after, `requests: 11`, and one *lab-scoped* SQL injection finding.

### DVWA High
Use a new or continuing valid PHP session; run a fresh secure session prompt and set `security=high`. Confirm the DVWA interface is operating at High security.
```powershell
$secure = Read-Host "DVWA PHPSESSID" -AsSecureString
$sessionId = [System.Net.NetworkCredential]::new("", $secure).Password
$env:VULNORA_SESSION_COOKIE = "PHPSESSID=$sessionId; security=high"
Remove-Variable secure, sessionId

.\vulnora.exe dvwa-sql-confirm `
  -u http://192.168.189.128/dvwa/ `
  -expected-security high `
  -cookie-env VULNORA_SESSION_COOKIE `
  -authorize-lab -active `
  -output .\dvwa-high-v085.json
Get-Content .\dvwa-high-v085.json
```
Expected from the previous High observations: both rounds show `[1,0,0,0]`, classification `not_demonstrated`, no findings. High security is **not thereby proven immune to SQL injection**.

### Cleanup
```powershell
Remove-Item Env:\VULNORA_SESSION_COOKIE -ErrorAction SilentlyContinue
```

## Inspect succinct output
```powershell
foreach ($file in @('.\dvwa-low-v085.json','.\dvwa-high-v085.json')) {
  $r = Get-Content $file -Raw | ConvertFrom-Json
  [PSCustomObject]@{
    Report = $file
    Security = $r.security_level
    Assessment = $r.assessment
    Exploitability = $r.exploitability_assessment
    Requests = $r.requests
    Findings = @($r.findings).Count
    Round1 = ($r.rounds[0].semantic_evidence.record_counts -join ',')
    Round2 = ($r.rounds[1].semantic_evidence.record_counts -join ',')
  }
}
```

## Caveats
- Confirmation is scoped to boolean SQL predicate influence on DVWA GET `id`; data extraction, credential compromise and additional business impact are not tested.
- Complete security pre/post verification is required. The command deliberately fails closed.
- Send only the redacted JSON report, not PHPSESSID or request cookies.
