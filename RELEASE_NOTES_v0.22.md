# Vulnora v0.22: Session Timeout Assessment

Adds **two reusable Go operations** (35 total): `time.wait`, `response.session_timeout_outcome`.

The timeout operation compares protected access before and after a **measured** interval. For the absolute-timeout case, it also checks an intermediate authenticated request. A server `401` or `403` with the protected marker absent after the interval produces `secure` (a diagnostic classification of the configured observation window); continued `200` with the marker produces `violation_candidate`. Any missing precondition or ambiguous response produces `inconclusive`, with a reason.

The engine records the HTTP statuses, measured elapsed seconds, configured timeout, mode, resource URL and step references in `observations[].evidence_records`. No cookie values or response bodies are stored in these new evidence records.

**Limitations:** These are controlled observations, not definitive proof of a production session timeout policy. The start of the observed window is not necessarily the real server-side session creation time; the absolute fixture is designed around the workflow's timing. The operation does not independently prove identity, measure browser cookie expiration or distinguish all causes of server-side denial. Workflow checks cannot directly confirm vulnerabilities or grant capabilities from these outcomes.

## Windows setup

```powershell
go test ./...
go build -o vulnora.exe ./cmd/vulnora
php -S 127.0.0.1:8080 -t lab
```

Run the next commands from a separate PowerShell terminal.

## Generate a fresh PHP session for each test

The following obtains a server-issued session cookie without printing its value to the terminal. Re-run it before *each* timeout workflow, because a successful timeout expires the previous session.

```powershell
$session = New-Object Microsoft.PowerShell.Commands.WebRequestSession
Invoke-WebRequest -Uri 'http://127.0.0.1:8080/session-timeout.php' `
  -Method Post -Body @{action='login'} -WebSession $session | Out-Null
$issued = $session.Cookies.GetCookies([uri]'http://127.0.0.1:8080/') |
  Where-Object Name -eq 'PHPSESSID' | Select-Object -First 1
if (-not $issued) { throw 'PHPSESSID not issued' }
$env:VULNORA_SESSION_COOKIE = "$($issued.Name)=$($issued.Value)"
```

### Idle timeout (2 seconds in the bundled fixture)

```powershell
.\vulnora.exe scan -u http://127.0.0.1:8080/ `
  -scope path `
  -auth-contexts auth-contexts.session.example.json `
  -workflows examples/session-idle-timeout `
  -output idle-timeout.json
```

Expect one observation with `timeout_outcome: secure`, `timeout_mode: idle`, `policy_seconds: 2` and `elapsed_seconds` at least 2. The server fixture returns 401 after inactivity.

### Absolute lifetime (4 seconds in the bundled fixture)

**Repeat the fresh-session procedure above**, then:

```powershell
.\vulnora.exe scan -u http://127.0.0.1:8080/ `
  -scope path `
  -auth-contexts auth-contexts.session.example.json `
  -workflows examples/session-absolute-timeout `
  -output absolute-timeout.json
```

Expect one observation with `timeout_outcome: secure`, `timeout_mode: absolute`, `policy_seconds: 4`, elapsed time at least 4, and a successful intervening protected-resource request. The intermediate request demonstrates continued access during the assessment window, but **does not establish a cryptographically verified session creation timestamp**.

### Negative case: session already expired

Re-run the idle workflow **without logging in again**. Expect `timeout_outcome: inconclusive` and `timeout_reason: precondition_not_met`, not a vulnerability finding.

Clean up:

```powershell
Remove-Item Env:VULNORA_SESSION_COOKIE -ErrorAction SilentlyContinue
```

## Validation

- `go test ./...` and `go vet ./...` passed.
- Local PHP fixture: idle timeout returns `secure`, absolute timeout returns `secure`.
- Invalid session returns `inconclusive` with `precondition_not_met`.
- Regression cases include insufficient elapsed time, mismatched contexts, misleading login responses and missing/invalid intermediate activity.
- Windows amd64 binary compiled successfully.

This release uses no GitHub operations and makes no background requests.
