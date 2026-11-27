# Vulnora v0.20: Server-issued session diagnostics

## New Go operations

- `response.session_cookie_issued`: checks that an HTTP 2xx response issued a nonempty named cookie with `HttpOnly` and an explicit `SameSite` attribute; for HTTPS URLs, `Secure` is also required. It **does not** assert authentication, ownership, or secure expiry. Cookies are never placed in the JSON evidence.
- `response.session_invalidation_observed`: given responses from the **same protected endpoint and same named request context**, requires a successful pre-invalidation response containing an expected protected marker, then an HTTP 401 or 403 without that marker after an explicitly configured invalidation action. It is observation-only and does **not** grant verified capabilities.

Both operations are in `internal/operations/response/session_lifecycle.go`, registered in the existing response package. Existing 29 operations and workflow names remain unchanged. Total: **31 operations**.

## Local-only PHP fixture

`lab/session-lifecycle.php` uses PHP native `session_start()`, `session_regenerate_id(true)`, and `session_destroy()`. It uses server-side session storage instead of role cookies supplied by the client. This is a controlled diagnostic fixture, not a production login system. Cookie attributes are `HttpOnly`, `SameSite=Lax`, and `Secure` for HTTPS. The fixture accepts a lab-only POST `action=login` with **no credentials**; never deploy it publicly.

## Windows test 1: Cookie issuance

Start lab in terminal A:

```powershell
php -S 127.0.0.1:8080 -t lab
```

In terminal B:

```powershell
.\vulnora.exe scan -u http://127.0.0.1:8080/ `
  -scope path -active `
  -workflows examples/server-session-issue `
  -output session-issue.json
```

Expected: `server-session-cookie-issued` in `observations`, one workflow executed, one workflow POST request. Existing PHP findings may also appear.

## Windows test 2: Server-side logout / session invalidation

Use a fresh server-issued cookie. Do **not** print or paste its value into chat, YAML, Git, or reports.

```powershell
$session = New-Object Microsoft.PowerShell.Commands.WebRequestSession
Invoke-WebRequest -Uri 'http://127.0.0.1:8080/session-lifecycle.php' `
  -Method Post -Body @{action='login'} -WebSession $session | Out-Null
$issued = $session.Cookies.GetCookies([uri]'http://127.0.0.1:8080/') |
  Where-Object Name -eq 'PHPSESSID' | Select-Object -First 1
if (-not $issued) { throw 'PHP session cookie was not issued' }
$env:VULNORA_SESSION_COOKIE = "$($issued.Name)=$($issued.Value)"

.\vulnora.exe scan -u http://127.0.0.1:8080/ `
  -scope path -active `
  -auth-contexts auth-contexts.session.example.json `
  -workflows examples/server-session-expiry `
  -output session-expiry.json

Remove-Item Env:VULNORA_SESSION_COOKIE -ErrorAction SilentlyContinue
```

Expected: `server-session-invalidation` in `observations`, one workflow executed, three workflow HTTP requests, and an evidence record with HTTP 200 baseline and HTTP 401 afterward. The workflow deliberately logs out the lab session; repeat login to rerun it.

## Verification limits

- A cookie being issued does not mean it belongs to an authenticated identity.
- A change from HTTP 200 to 401 after logout shows a bounded session-invalidation observation; it does not independently establish comprehensive session security, global logout, timeout behavior, or that the server uses a secure production identity provider.
- Both demonstration workflows require `-active` due to explicit POST requests. They must only be used on an authorized local environment. Never submit active workflows against third-party sites without permission.
- The scanner does not automatically acquire and reuse a newly issued cookie across workflow requests; the named-context environment variable is populated explicitly by the tester.
- v0.19's authorization verification still reports `production_identity_verified: false` for the self-declared lab role cookies.

## Validation performed

`go test ./...` passed; Windows amd64 binary cross-compiled; Python-driven localhost PHP integration test produced one issuance observation and one invalidation observation; report error count zero in both tests. Negative tests include missing HttpOnly/SameSite, empty cookies, missing Secure over HTTPS, unchanged authenticated responses, differing contexts/resources, public markers, and HTTP 200 login pages.
