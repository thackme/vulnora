# Vulnora v0.65: First-Class Isolated Authentication Operations

## Scope

The normal JSON/YAML workflow registry now includes two **first-class** Go operations:

- `auth.form_login`: fetch exactly one supported HTML POST form from an approved relative `login.php` endpoint; fill the `username` and `password` fields using `VULNORA_USERNAME` and `VULNORA_PASSWORD`; preserve hidden controls; submit via the isolated workflow cookie jar. The returned receipt contains no secret values. A successful submission is **not** considered proof of authentication.
- `auth.verify_session`: request a specific protected page using the same isolated cookie jar, check a configured application marker and reject redirects to login. It returns a boolean consumed by the ordinary workflow executor.

The registered operations are composed through `examples/first-class-auth-session/session-observation.json`. The workflow generates an **observation only**, not a vulnerability finding or authorization-bypass claim. It uses one explicitly approved login POST and read-only GET verification. Its own session is not shared with the crawler or other workflows.

## Deliberate restrictions

- **Initial implementation is localhost-only**: target must be `http://127.0.0.1` with any local test port, and `-active` is required. Non-loopback targets are refused before sending requests. This restriction does *not* change the separately authorized private-IP `auth-workflow` DVWA bridge from v0.64.
- The built-in login form accepts a single unambiguous, URL-encoded HTML POST form with named `username` and `password` inputs and a same-page `login.php` action. It is not yet a general SSO, JavaScript login or CSRF-rotation implementation.
- Login credentials come only from process environment variables; no workflow field may contain them. Only bounded form fields are submitted. No credential values, raw cookies or protected-page bodies are put in the report.
- `auth.verify_session` requires a configured positive marker; HTTP 200 alone cannot verify login. Reports use `auth_status: isolated_workflow_session_verified` for successful isolated workflow verification, **not** globally authenticated crawling.
- The prior generic `http.request` operation remains available for approved scoped request execution. This release does not add unrestricted authentication requests or a general private-network workflow permission.

## Local Windows test

Start in one PowerShell window from the unpacked project root:

```powershell
php -S 127.0.0.1:8080 -t lab
```

In another PowerShell window:

```powershell
$env:VULNORA_USERNAME = 'vulnora-lab'
$env:VULNORA_PASSWORD = 'vulnora-lab-pass'
.\vulnora.exe plan -workflows examples/first-class-auth-session
.\vulnora.exe scan -u http://127.0.0.1:8080/ -scope path -active -auto-probes=false -workflows examples/first-class-auth-session -workflow-ids first-class-session-observation -output auth-session-v065.json
Remove-Item Env:\VULNORA_USERNAME, Env:\VULNORA_PASSWORD
```

Expected: one workflow observation, no confirmed vulnerabilities from the authentication workflow, and `auth_status: isolated_workflow_session_verified`. The rest of the ordinary scanner may report unrelated *potential* PHP exposures.

Negative tests: incorrect credentials should produce no auth observation; absent `-active` or a network target should stop before the workflow sends requests.

## Remaining work

The existing DVWA JSON bridge remains the correct tool for the independently validated Metasploitable assessment. Before extending normal workflows to that private-network lab, the Go operation layer still needs explicit per-target authorization, verified session state sharing for approved steps, CSRF-aware security-state configuration, bounded SQL control construction, and semantic verifier composition. Do not claim that v0.65 already performs the complete DVWA SQL test through standard workflow operations.

## Development checks

- `go test ./...` passes.
- `go vet ./...` passes.
- Windows AMD64 cross-build passes.
- Simulated authenticated session, wrong credential, ambiguous form, and non-loopback rejection tests pass.
- Windows and DVWA end-user validation remain pending.
