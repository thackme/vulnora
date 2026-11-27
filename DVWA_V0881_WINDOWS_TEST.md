# v0.88.1 DVWA Windows validation

Use a newly authenticated private DVWA lab session and keep its PHPSESSID private.

```powershell
$secure = Read-Host "DVWA PHPSESSID" -AsSecureString
$id = [System.Net.NetworkCredential]::new('', $secure).Password
$env:VULNORA_SESSION_COOKIE = "PHPSESSID=$id; security=low"
Remove-Variable secure,id
.\vulnora.exe dvwa-command-post -u http://192.168.189.128/dvwa/ -expected-security low -cookie-env VULNORA_SESSION_COOKIE -authorize-lab -active -output .\dvwa-command-low-v0881.json
Get-Content .\dvwa-command-low-v0881.json
```

Set `security=high` in the cookie and repeat with `-expected-security high -output .\dvwa-command-high-v0881.json`. In both cases verify the corresponding DVWA security level, authentication, and baseline ping behavior. Clear the environment variable at the end:

```powershell
Remove-Item Env:\VULNORA_SESSION_COOKIE
```

Do not assume High security prevents all command injection. If the baseline is missing, outcome must be `inconclusive` with no command-separator probes sent. A confirmed finding is scoped only to bounded lab echo-marker output, not broader execution capability.
