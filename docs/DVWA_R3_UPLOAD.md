# DVWA bounded R3 file-upload verification

The regular `vulnora scan` performs **no DVWA upload writes by default**.
This check is restricted to an explicitly authorized, private IPv4 HTTP DVWA
`/dvwa/` root, an authenticated session with verified `security=low`, and
`VULNORA_R3_UPLOAD_APPROVED=YES`. It does not add a new CLI flag.

## Run on an owned isolated training lab

In PowerShell, with an existing authorized Low-security DVWA session saved
in `VULNORA_SESSION_COOKIE` (never print or check in this secret):

```powershell
$env:VULNORA_R3_UPLOAD_APPROVED = 'YES'
vulnora scan `
  -u http://192.168.28.130/dvwa/ `
  -scope path `
  -session-cookie-env VULNORA_SESSION_COOKIE `
  -active -authorize-lab -browser-xss `
  -max-pages 60 -max-requests 240 -max-active-requests 80 `
  -timeout 15s `
  -output 'D:\EST_TEST\EST_4\Evidence\DvWA\full-auto-r3.json'
Remove-Item Env:\VULNORA_R3_UPLOAD_APPROVED -ErrorAction SilentlyContinue
```

Use your own authorized lab URL and report path. This proof is intentionally
not selectable through the Mutillidae-specific R3 workflow and must not be
used on production deployments.

## Bounded controls

The automatic DVWA scheduler reserves **seven HTTP and seven active requests**
for this module in addition to its SQL/XSS/R8/FI checks. The module verifies
the authenticated Low security page, verifies the fixed upload form, uploads a
uniquely named 1-pixel inert PNG, retrieves and checks exact image bytes,
uploads a uniquely named fixed PHP **echo-only** canary, requests its exact
same-origin DVWA upload path, then re-verifies authenticated Low security.

Only the exact returned PHP marker, independent PNG acceptance/retrieval,
submission success, and both security guards can confirm
`confirmed_bounded_php_upload_execution`. A successful POST alone is **not**
proof of execution. No command execution, remote shell, arbitrary file read,
or exfiltration is used. No response body or session cookie is exported.

Reports add a finding only after the complete bounded proof. Otherwise
the check returns an explicit negative, observation or inconclusive
parameter-assessment outcome. It cannot claim production exploitability.

**Cleanup:** Both test files can persist under the DVWA server's
`hackable/uploads/` directory. After collecting evidence, the lab owner
must delete only the generated `vulnora-r3-*.png` and
`vulnora-r3-*.php` files created by the approved tests. Vulnora does not
automatically remove them or issue delete requests.
