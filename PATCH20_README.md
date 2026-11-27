# Patch 20 — R8 isolated PHP session-lifecycle controls

Run `powershell -ExecutionPolicy Bypass -File .\Vulnora_Patch20\INSTALL_PATCH20.ps1` from the Vulnora root **after extracting this ZIP into the repository root**.

Changes:
- Registers a single non-networking `verify.r8_lifecycle_fixture` marker operator.
- Validates exact, fixed JSON definition for automatic catalog loading.
- Scanner selects the definition automatically; for ordinary targets it skips with a reason.
- Adds the explicit allowlisted R8 mapping to `tools/v09948full/live.go` for later evidence reconciliation.
- Authorized operation requires `-active -authorize-lab -scope path`, an exact `http://127.0.0.1:PORT/r8-session-fixture.php` target, `VULNORA_R8_LIFECYCLE_APPROVED=YES`, finite `-max-requests`, and **no supplied scanner authentication context**.
- The lifecycle operation uses an independent no-proxy client and cookie jar, no redirects, exactly six HTTP requests (anonymous GET, login POST, protected GET, logout POST, post-logout GET, old-cookie replay GET). Cookies and response bodies are never exported.
- A successful control is recorded as an **observation**, never a vulnerability finding. Outcome `controls_observed` means fixture behavior was verified, not that a session vulnerability was detected. `inconclusive` means controls incomplete. Unapproved workflows remain skipped/not assessed.
- No changes to existing read-only `r8-session-access-evidence` workflow or Git.

Test:
```
go test ./internal/r8lifecycle ./internal/scanner ./internal/workflow ./internal/operations/verification ./tools/v09948full -count=1
go test ./... -count=1
go vet ./...
```

Run against the user's previously verified disposable fixture:
```
$env:VULNORA_R8_LIFECYCLE_APPROVED='YES'
go run ./cmd/vulnora scan -u 'http://127.0.0.1:8080/r8-session-fixture.php' -scope path -active -authorize-lab -workflows workflows -workflow-ids r8-controlled-session-lifecycle -auto-probes=false -max-pages 1 -max-requests 16 -output v09948-r8-lifecycle-p20.json
Remove-Item Env:VULNORA_R8_LIFECYCLE_APPROVED
```

Using `-workflow-ids` above is a controlled acceptance test only. The workflow is also installed in `workflows` and automatically considered when no IDs are selected. The source ZIP available to the assistant predates the local scanner version shown in the conversation; the guarded installer must be run and the complete test suite verified on the user's current source before claiming Patch 20 is fully integrated.

IMPORTANT: The existing `TestV09948OutcomeLedgerAccountsForEveryInstalledWorkflow` test (if present) may assume a hardcoded count of nine installed workflows. Adding a catalog definition means its count assertion should be updated to count dynamically, not suppress any skip outcomes.
