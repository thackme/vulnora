# P389 R2 multipart runner hotfix

Apply the two Go files under `tools/r2dual/` to the existing project, preserving paths.

The runner now uses the **existing PHP-FPM fixture** at `http://127.0.0.1:18100/multipart.php`, which the user verified returns `{"fixture_id":"vulnora-r2-fpm-v09941","received":true}` for multipart field `probe` and `received:false` for a missing file.

The existing restricted FPM endpoint `http://127.0.0.1:18099/state_probe.php` and CGI endpoint `http://127.0.0.1:18101/argument_probe.php` are unchanged. No Nginx, permissions, or PHP fixture change is needed. The fixture asserts receipt only, not byte-level marker validation or any PHP memory CVE effect. The output remains `review_required`.

Focused local test: `go test ./tools/r2dual -count=1` passed. Docker live test requires user's running containers.

Windows PowerShell:

```powershell
go test ./tools/r2dual -count=1
go run ./tools/r2dual -root . -output p389-r2-dual-multipart-fixed.json
```

Expected: `review_required (12/12 scoped checks; 12 requests; ... distinct FPM workers)`. R2 native memory exploitation remains unverified.
