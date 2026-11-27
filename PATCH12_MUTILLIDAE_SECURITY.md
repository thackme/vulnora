# v0.99.48 Patch 12 — Mutillidae security-level initialization

Apply to an existing Patch 11 project by extracting this ZIP into the repo root. This is a targeted patch, **not** a v0.99.48 milestone closure.

## Changes
- Optional `-mutillidae-security-level 5` for exact authorized private HTTP `/mutillidae/` root with existing environment-backed credential login.
- Uses the installed Mutillidae handler's documented `do=toggle-security` GET, cycles 0 -> 1 -> 5, verifies each transition on the authenticated protected upload page, stops on mismatch.
- Only the fixed target, action and query get a narrowly scoped exception to the scanner's state-changing-GET deny rule. Other state-changing GETs remain blocked.
- Reports `mutillidae_security` containing original, requested, verified levels, status and toggle count, no secrets.
- Counts the login POST in `authentication_posts` and security toggles in `active_requests`; all HTTP requests use scanner request ceiling. Does not loosen R3's own preflight or approvals.
- Rejects security-level initialization without credential login, authorized active private lab, and explicit >=8 HTTP request budget. The only accepted requested setting is 5.

**Important:** Mutillidae's handler also writes security level to its database, so this action may affect other sessions or persist. This patch **does not silently restore** the previous level. Perform only on your owned lab, with explicit intent to change it to 5.

## Test locally
```powershell
go test ./... -count=1
go vet ./...
```

## Live test 1 — verify security setting, without R3 upload controls
Assumes `VULNORA_MUT_USER` and `VULNORA_MUT_PASSWORD` are already set in PowerShell.
```powershell
Remove-Item Env:VULNORA_R3_UPLOAD_APPROVED -ErrorAction SilentlyContinue
go run ./cmd/vulnora scan `
  -u http://192.168.28.130/mutillidae/ `
  -scope path -active -authorize-lab `
  -mutillidae-user-env VULNORA_MUT_USER `
  -mutillidae-password-env VULNORA_MUT_PASSWORD `
  -mutillidae-security-level 5 `
  -auto-probes=false -max-pages 10 -max-requests 80 -timeout 45s `
  -output .\v09948-p12-security-only.json
$r = Get-Content .\v09948-p12-security-only.json -Raw | ConvertFrom-Json
$r.auth_status
$r.mutillidae_security | Format-List *
$r.workflow_outcomes | Where-Object id -eq 'r3-mutillidae-upload-bounded' | Format-List *
```
Expected: verified level 5, 0 or 1 or 2 toggle requests, `not_assessed` R3 due to missing explicit upload approval, no upload POST.

## Live test 2 — R3 bounded upload controls (only after reviewing step 1)
```powershell
$env:VULNORA_R3_UPLOAD_APPROVED = 'YES'
go run ./cmd/vulnora scan `
  -u http://192.168.28.130/mutillidae/ `
  -scope path -active -authorize-lab `
  -mutillidae-user-env VULNORA_MUT_USER `
  -mutillidae-password-env VULNORA_MUT_PASSWORD `
  -mutillidae-security-level 5 `
  -auto-probes=false -max-pages 10 -max-requests 80 -timeout 45s `
  -output .\v09948-p12-r3-upload.json
Remove-Item Env:VULNORA_R3_UPLOAD_APPROVED -ErrorAction SilentlyContinue
```
The R3 workflow has its own three-request bound and submits two inert controls. Treat outcome as upload-policy observation, not code execution evidence. Remove any generated `vulnora-*` upload artifacts as appropriate.

## Limitations
- Tested with local Go HTTP fixtures, not yet verified against the user's Windows XAMPP deployment.
- The initialization operation is specific to this Mutillidae version; scanner fails closed on mismatched or missing server security banners.
- If a toggle changes persistent state but verification fails, state **may already have changed**; check the lab UI before retrying. No automatic reversal.
- R1-R9 coverage, real PHP compatibility, and 31/31 v1 scope acceptance remain open.
