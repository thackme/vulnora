# Vulnora v0.21: Session Rotation and Post-Logout Reuse Diagnostics

This release builds on v0.20 and adds **two reusable, non-destructive Go response operations**, bringing the registry to **33** operations. Both are diagnostic observations, not independent vulnerability confirmations.

## Operations

- `response.session_id_rotated`: Compares nonempty values of a named `Set-Cookie` session cookie from two successful HTTP responses for the same resource and named request context. Returns true only if the opaque cookie values changed; never exports cookie values. A changed value alone does not prove an authenticated user, secure rotation semantics, or old-ID invalidation.
- `response.session_reuse_denied`: Requires authenticated-looking content before logout, a successful explicit logout POST, and HTTP 401/403 denial when accessing the identical resource afterward using the same configured context. It does not establish time-based expiry or prove the old session ID was invalidated on all endpoints.

Workflows live in `examples/session-rotation` and `examples/session-reuse`. The `lab/session-rotation.php` fixture deliberately echoes a pre-login session cookie using `Set-Cookie` **solely for the diagnostic comparison**. Do not deploy it to production.

## Windows tests

Build if desired:

```powershell
go test ./...
go build -o vulnora.exe ./cmd/vulnora
```

Start the lab in one terminal:

```powershell
php -S 127.0.0.1:8080 -t lab
```

### Session ID rotation after login

Obtain a **pre-login**, server-issued lab session cookie without displaying it:

```powershell
$webSession = New-Object Microsoft.PowerShell.Commands.WebRequestSession
Invoke-WebRequest -Uri 'http://127.0.0.1:8080/session-rotation.php' -WebSession $webSession | Out-Null
$cookie = $webSession.Cookies.GetCookies([uri]'http://127.0.0.1:8080/') | Where-Object Name -eq 'PHPSESSID' | Select-Object -First 1
if (-not $cookie) { throw 'No lab PHPSESSID cookie returned' }
$env:VULNORA_SESSION_COOKIE = "$($cookie.Name)=$($cookie.Value)"

.\vulnora.exe scan -u http://127.0.0.1:8080/ `
  -scope path -active `
  -auth-contexts auth-contexts.session.example.json `
  -workflows examples/session-rotation `
  -output session-rotation.json
```

Expected: one `server-session-id-rotation` diagnostic observation.

### Post-logout session reuse denial

Use a **new** session, because rotation and logout change/invalidate existing session IDs:

```powershell
$webSession = New-Object Microsoft.PowerShell.Commands.WebRequestSession
Invoke-WebRequest -Uri 'http://127.0.0.1:8080/session-lifecycle.php' -Method Post -Body @{action='login'} -WebSession $webSession | Out-Null
$cookie = $webSession.Cookies.GetCookies([uri]'http://127.0.0.1:8080/') | Where-Object Name -eq 'PHPSESSID' | Select-Object -First 1
if (-not $cookie) { throw 'No lab PHPSESSID cookie returned' }
$env:VULNORA_SESSION_COOKIE = "$($cookie.Name)=$($cookie.Value)"

.\vulnora.exe scan -u http://127.0.0.1:8080/ `
  -scope path -active `
  -auth-contexts auth-contexts.session.example.json `
  -workflows examples/session-reuse `
  -output session-reuse.json
```

Expected: one `server-session-reuse-denied` observation. The test **logs out** its configured session.

Clear the variable afterward:

```powershell
Remove-Item Env:VULNORA_SESSION_COOKIE -ErrorAction SilentlyContinue
```

## Boundaries

- Idle timeout and absolute lifetime are **not implemented** here. They require an elapsed-time-aware policy evaluation and proof that the same server-side session was denied after a configured interval. Do not infer timeout compliance from client cookie expiry or a simple response difference.
- These checks do not promote a vulnerability to `confirmed`, and do not grant verified capabilities.
- Cookies may still be present in the process environment during the scan. Treat your local shell, process environment and any debug logs as sensitive.
- Legacy YAML/JSON workflow operation names and the CLI are unchanged.
- Run only against systems you own or are authorized to assess. No changes pushed to GitHub.

## Validation

All Go tests and `go vet ./...` passed. The Linux integration build observed one diagnostic for each workflow against a fresh PHP lab server; Windows cross-compile passed. The Windows release includes all source, fixtures and tests.
