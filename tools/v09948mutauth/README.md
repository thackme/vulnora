# Vulnora v0.99.48 — Mutillidae authenticated upload + PHP-info evidence

Incremental verifier for the **authorized Windows XAMPP Mutillidae lab**. No original Vulnora engine files are overwritten.

The verifier performs a small, bounded sequence on exactly the private IP supplied with `-base` and `-allow-host`; redirects are **never automatically followed**. It does not export credentials, session cookies, CSRF/hidden values, or response bodies. The entire report remains `review_required`.

## Prerequisites

The source and test binary compile on Go 1.23+. Mutillidae must be reachable at `http://192.168.28.130/mutillidae/` (adjust only for your authorized private VM). A response may take ~16 seconds, so the default timeout is 45 seconds per request.

## 1. Preflight: no credentials, no uploads

```powershell
cd D:\EST_Test\EST_3\vulnora
go test ./... -count=1
go vet ./...
go run ./tools/v09948mutauth `
  -base "http://192.168.28.130" `
  -allow-host 192.168.28.130 `
  -authorize-lab `
  -output .\v09948-mutillidae-preflight.json
```

Expected: **two GET requests**: unauthenticated PHP-info marker inspection and upload-route authentication guard. Report contains **no configuration values**. A 302 redirect to the same-app login is a scoped pass for the guest guard only.

## 2. Optional: authenticate and inspect upload form (no upload)

Use credentials for a dedicated Mutillidae test account; **DVWA credentials are unrelated**. Enter credentials locally (never share the values in chat). The tool reads environment variables:

```powershell
$env:VULNORA_MUT_USER = Read-Host "Mutillidae test username"
$env:VULNORA_MUT_PASSWORD = Read-Host "Mutillidae test password" -AsSecureString | ForEach-Object {
  $ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($_)
  try { [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr) }
  finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr) }
}

go run ./tools/v09948mutauth `
  -base "http://192.168.28.130" `
  -allow-host 192.168.28.130 `
  -authorize-lab `
  -output .\v09948-mutillidae-auth.json
```

The tool discovers an HTML POST login form, submits its credential fields and hidden inputs to a **scoped** login destination, then checks whether the upload page exposes a real `multipart/form-data` file input. If the form is missing or still protected, it stops without uploading.

## 3. Optional: two inert upload controls

Only after reviewing the authenticated form, repeat the command with `-upload-test`. This submits two **text-only** files containing `VULNORA_STATIC_TEXT_ONLY_V09948`, one ending in `.txt`, the other in `.invalidext`. The latter tests extension policy **without introducing executable code**. The tool does not open, execute, or download either file. Both attempts remain `observed` pending human review of acceptance vs rejection and any persisted files.

```powershell
go run ./tools/v09948mutauth `
  -base "http://192.168.28.130" `
  -allow-host 192.168.28.130 `
  -authorize-lab `
  -upload-test `
  -output .\v09948-mutillidae-upload.json
```

Inspect the result:

```powershell
$r = Get-Content .\v09948-mutillidae-upload.json -Raw | ConvertFrom-Json
$r.requests
$r.checks | Format-Table area,name,status,http_status,duration_ms,detail -Wrap
$r.pending
Remove-Item Env:\VULNORA_MUT_USER,Env:\VULNORA_MUT_PASSWORD -ErrorAction SilentlyContinue
```

**Safety and interpretation:** This laboratory may persist uploaded artifacts; remove both test files through the lab administrator interface or directly from the lab storage afterward. The verifier rejects out-of-scope origins and form actions, never follows redirects, has a hard limit of ten requests, and writes the report with private filesystem permissions where supported. A successful HTTP response does **not** establish that the extension was allowed, that the content was stored, or that unsafe upload execution is possible. Inspect the application response manually before drawing that conclusion. R9's accessible `phpinfo()` page is only an exposure **candidate** until reviewer approval. R2, R4 and all independent v1 acceptance remain pending.
