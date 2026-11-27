# Vulnora v0.22.1: Self-contained PHP timeout session workflows

This patch fixes the fragile external-login setup in the v0.22 timeout examples. In the local PHP lab, sessions expire in 2 seconds (idle) or 4 seconds (absolute); manual login followed by launching a separate scanner could exhaust that period before the baseline request.

## Changes

- `http.request` accepts `auth_context: workflow_session`. Each workflow gets a **fresh isolated HTTP cookie jar**. Cookies are acquired from the server's `Set-Cookie` response and automatically sent to subsequent requests in **that same workflow only**.
- The idle and absolute timeout examples now **POST a lab login inside their workflow**, then make the baseline and subsequent checks against the same server-issued session.
- The absolute timeout evidence now includes `intermediate_status` and `intermediate_elapsed_seconds`. The CLI prints timeout outcome, reason, baseline, final, and intermediate statuses and timing.
- Login POST remains **opt-in via `-active`**, bound by existing request scope and budget controls. No credentials or raw session identifiers are written to JSON reports. No workflows from earlier versions were removed.
- All 35 registered operation names remain unchanged: this version extends an existing HTTP operation and the evidence model rather than adding a new operation.

## Windows instructions

Run from the extracted project root, with PHP available. In one PowerShell terminal:

```powershell
php -S 127.0.0.1:8080 -t lab
```

In another terminal, **no manual login or environment variable is needed**:

```powershell
.\vulnora.exe scan -u http://127.0.0.1:8080/ `
  -scope path -active `
  -workflows examples/session-absolute-timeout `
  -output absolute-timeout.json
```

Expected `observations[0].evidence_records[-1]` (last evidence record):

- `timeout_outcome: secure`
- `baseline_status: 200`
- `intermediate_status: 200` at roughly 2 seconds
- `http_status: 401` after roughly 4 seconds

For idle timeout:

```powershell
.\vulnora.exe scan -u http://127.0.0.1:8080/ `
  -scope path -active `
  -workflows examples/session-idle-timeout `
  -output idle-timeout.json
```

Expected: `secure`, baseline `200`, final `401` after about 2 seconds.

Run regression tests and rebuild locally if desired:

```powershell
go test ./...
go build -o vulnora.exe ./cmd/vulnora
```

## Validation and limitations

- `go test ./...`, `go vet ./...` and Windows amd64 cross-compilation passed.
- Both updated workflows passed with a fresh PHP development server. The absolute test returned baseline HTTP 200, intermediate HTTP 200 at 2 seconds, and HTTP 401 after 4 seconds; idle test returned 200 then 401 after 2 seconds.
- Added integration regression checks for cookie-jar isolation, credential redaction in reports, and disallowing POST without `-active`.
- A `secure` observation means this **specific fixture's configured policy check passed**. It does not establish production user identity or prove that a denial was caused only by server-side timeout in other applications.
- Cookie jars are workflow-scoped and temporary; this implementation does **not** perform arbitrary website logins or bypass authentication.
- Earlier example commands using a manually provided cookie continue to work on other workflow directories; only these timeout examples use `workflow_session`.

No GitHub changes were made.
