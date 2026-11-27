# Vulnora v0.55: Bounded CSRF Form Refresh and Compatibility Fixture

## Changes
- Registered `http.form_refresh`: an explicitly configured, single scoped GET after a workflow-session POST returns HTTP 403 with the configured CSRF-rejection text.
- The operation does **not** retry POST automatically. Workflows must explicitly extract a fresh token and submit a separately approved harmless input.
- Refuses cross-origin form refreshes, userinfo/query/fragment refresh paths, missing session context, unexpected rejection statuses and non-HTML refresh responses.
- Adds `examples/refresh-post-session/refresh.yaml`: a 13-step observation workflow.
- Adds `lab/compatibility-demo/`: a differently structured PHP form with token rotation on successful POST and two forms on the page. This fixture is written for Vulnora and **does not qualify as independently developed software**.
- Adds unit tests for positive and negative refresh cases and redacted evidence.

## Windows PowerShell validation
Start the PHP server in one window:

```powershell
php -S 127.0.0.1:8080 -t lab
```

Run from the `vulnora` directory:

```powershell
.\vulnora.exe plan -workflows examples/refresh-post-session
.\vulnora.exe scan `
  -u http://127.0.0.1:8080/compatibility-demo/ `
  -scope path `
  -workflows examples/refresh-post-session `
  -workflow-ids approved-csrf-refresh-observation `
  -active -auto-probes=false `
  -output csrf-refresh-report.json
```

Expected: one executed workflow, four active POST attempts, one `observed` finding in `observations`, zero vulnerability findings and evidence record `http.form_refresh`. The application returns one stale-token 403 and one invalid-token 403. The refresh GET is separately scoped and counted as a workflow HTTP GET.

## Limitations
- No general session expiration recovery or automatic login; the operation handles only specifically recognized CSRF rejection in an explicitly approved workflow.
- No unbounded retries, no arbitrary arbitrary target selection, no automatic execution for newly discovered POST forms.
- The new fixture is **not** independent real-world validation. Future versions must exercise third-party, locally hosted authorized PHP applications and measure compatibility and false positives.
- A successful POST observation is not a vulnerability or exploitability claim.
