# Vulnora v0.89: Optional browser XSS execution proof

This is a **lab-only** browser verification module built with Node.js and Playwright Chromium. It does not add general JavaScript crawling to the Go scanner. It verifies two controlled DOM-marker events and the two unmodified baselines, under a separately authenticated DVWA browser context.

## Dependencies (Windows VM)

Install Node.js 20+ and run in Vulnora's extracted project directory:

```powershell
npm install --no-save playwright
npx playwright install chromium
```

The executable `vulnora.exe` does not need Node.js for other commands. Only `tools/dvwa-xss-browser.mjs` needs Playwright. Note: downloading Chromium is separate from the ZIP and may be restricted by your local network.

## Authenticate locally

Use an authorized DVWA session, preferably a new one. Do not paste the session identifier into chat or command history.

```powershell
$secure = Read-Host "DVWA PHPSESSID" -AsSecureString
$id = [System.Net.NetworkCredential]::new("", $secure).Password
$env:VULNORA_SESSION_COOKIE = "PHPSESSID=$id; security=low"
Remove-Variable secure,id
```

## Run DVWA Low

```powershell
node .\tools\dvwa-xss-browser.mjs `
  --u http://192.168.189.128/dvwa/ `
  --expected-security low `
  --authorize-lab --active `
  --output .\dvwa-xss-browser-low-v089.json
```

Read the report:

```powershell
Get-Content .\dvwa-xss-browser-low-v089.json
```

Expected (NOT yet verified on your VM): `assessment: confirmed_browser_xss_execution`, `findings: 1`.

## Run DVWA High

Refresh/replace the session if needed and update the environment variable to `security=high` (only with an authorized session):

```powershell
$secure = Read-Host "DVWA PHPSESSID" -AsSecureString
$id = [System.Net.NetworkCredential]::new("", $secure).Password
$env:VULNORA_SESSION_COOKIE = "PHPSESSID=$id; security=high"
Remove-Variable secure,id

node .\tools\dvwa-xss-browser.mjs `
  --u http://192.168.189.128/dvwa/ `
  --expected-security high `
  --authorize-lab --active `
  --output .\dvwa-xss-browser-high-v089.json
```

Expected for previously tested image-handler payload (NOT a promise): `assessment: not_demonstrated`, `findings: 0`.

Run `Remove-Item Env:\VULNORA_SESSION_COOKIE` afterward.

## Update the unified report

Use your previous 12 sources plus the v0.88.1 Low/High POST reports and the two v0.89 browser reports:

```powershell
$paths = @(
 '.\dvwa-low-v085.json', '.\dvwa-high-v085.json',
 '.\dvwa-xss-low-v086.json', '.\dvwa-xss-high-v086.json',
 '.\dvwa-fi-low-v086.json', '.\dvwa-fi-high-v086.json',
 '.\command-vulnerable-v086.json', '.\command-secure-v086.json',
 '.\loose-vulnerable-v086.json', '.\loose-secure-v086.json',
 '.\deser-vulnerable-v086.json', '.\deser-secure-v086.json',
 '.\dvwa-command-low-v0881.json', '.\dvwa-command-high-v0881.json',
 '.\dvwa-xss-browser-low-v089.json', '.\dvwa-xss-browser-high-v089.json'
)
.\vulnora.exe evidence-report -inputs ($paths -join ',') `
  -output .\unified-evidence-v089.json `
  -markdown .\unified-evidence-v089.md
```

Do not use `-manual-xss` with the same execution proof unless you intentionally want to retain a **separate operator-attested** record; otherwise it duplicates evidence for the same XSS condition.

Expected combined results **only if the two new browser reports pass**: 16 report sources, 8 source-classified confirmed findings (includes 1 browser XSS and 1 DVWA command), 2 unique potential issues, 8 negative controls, manual evidence 0. There are still only 7 tracked vulnerability categories; different targets and verification mechanisms produce separate findings.

## Boundaries and limitations

- Explicit `--authorize-lab --active` gates, private IPv4 only, exact `/dvwa/` scope, security-level verification before/after.
- Cookies are read only from an environment variable and never written to the report.
- Chromium context blocks cross-origin requests, POSTs, downloads, and requests outside `/dvwa/`.
- Two independent `<img onerror>` handlers add only an ephemeral DOM attribute. No cookies, network callbacks, exfiltration, shell access, or destructive operations.
- The browser-runner output is **source-reported automation**, not an independently signed or tamper-proof proof. Validate the environment and review results.
- A High non-demonstration is specific to the tested payload and browser configuration, not proof of general immunity.
- The Playwright browser runner was syntax-tested and unit-tested here, but could **not be executed against your private DVWA VM** in the build environment.
