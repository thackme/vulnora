# Explicit approvals for owned local PHP labs

This directory holds **non-secret, example approval documents** for a disposable Vulnora PHP lab. It is deliberately outside `lab/`, which is served by `php -S ... -t lab`.

## R3 upload approval (`r3-local-8080.json`)

The approval is valid **only** for `http://127.0.0.1:8080/`. It allows bounded active multipart controls against `upload-vulnerable/upload.php`, verification of retrieval through `r3-proof.php`, and an **explicitly enabled** fixed harmless PHP script execution control against the owned training fixture. It does not permit arbitrary commands, other uploads, different hosts or unrelated sites.

To use it, from the repository root:

```powershell
.\vulnora.exe scan `
  -u http://127.0.0.1:8080/ -scope path `
  -active -authorize-lab `
  -r3-control-file .\examples\approvals\r3-local-8080.json `
  -max-pages 60 -max-requests 240 -max-active-requests 80 `
  -timeout 10s -output .\demo-results\r3-local.json
```

**The file does not authorize a scan by its mere presence**. Vulnora requires the explicit `-r3-control-file` flag, active mode, lab authorization, discovery of the exact multipart form and remaining request budget. All regular installed workflows remain automatically selected.

### Repeating the same R3 test

This fixture stores two fixed test artifacts under `lab/upload-vulnerable/received/`. Before **repeating** the test against the persistent port-8080 lab, stop the PHP server, delete **only these two known lab-generated files**, then restart the server:

```powershell
Remove-Item -LiteralPath .\lab\upload-vulnerable\received\vulnora-r3-allowed.txt -ErrorAction SilentlyContinue
Remove-Item -LiteralPath .\lab\upload-vulnerable\received\vulnora-r3-exec.php -ErrorAction SilentlyContinue
```

Never delete other files or change this approval to target a real application. For disposable tests, use `lab/vulnora-validation/scan_lab.py`: that script creates its own port-specific R3 approval and uses an isolated temporary lab, so this fixed-port file is not suitable for its run.

## R8 authorization and session approvals

R8 uses explicit **process environment variables**, not an R3-style JSON approval file:

```powershell
$env:VULNORA_R8_AUTHZ_APPROVED = "YES"
$env:VULNORA_R8_LIFECYCLE_APPROVED = "YES"
```

These permit only the specifically implemented disposable loopback Alice/Bob and session-lifecycle fixtures, subject to Vulnora's target matching and budgets. Do not use these approvals against other sites.
