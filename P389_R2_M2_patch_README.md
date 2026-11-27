# P389 R2 / M2 focused engineering patch

Apply these 4 paths to the latest P389 project, preserving folders.

## Changes
- R2: `tools/r2dual` now performs two additional bounded multipart requests against the loopback FPM fixture (fixed inert `.txt` marker accepted; omitted file rejected). Expected dual-track total is **12/12 scoped checks**, not real memory-corruption or stale-native-state proof.
- R2: new PHP-FPM-only `lab/r2fpm/app/multipart_probe.php` handles marker entirely within PHP request-temp storage. No persisted upload or script execution.
- M2: `tools/advisoryaudit` adds `-require-recent`, rejecting unknown/stale recorded catalog refresh. Its metadata timestamp still does not independently prove upstream publication or vendor backports.

## Windows validation (existing Docker services)
```powershell
go test ./tools/r2dual ./tools/advisoryaudit -count=1
# The existing FPM container bind-mounts lab/r2fpm/app. Restart only if the file isn't visible.
go run ./tools/r2dual -root . -output p389-r2-dual-multipart.json
go run ./tools/advisoryaudit -php-versions 8.5.4,8.5.12 -require-recent -output p389-m2-audit.json
```

Dual track should print `review_required (12/12 scoped checks; 12 requests; ...)`, not `accepted`.

## Status not waived
- R2 native memory corruption/use-after-free/stale native state, real CVE reproduction, and raw CGI argument handling remain **unverified**.
- M2 timestamp freshness is local metadata. Vendor/backport provenance remains **unverified**.
- M5/P08: current strict bounded-effect semantics and existing passing Go tests are retained. No change was needed based on the available evidence; final end-to-end risk classification checks on real deployments remain pending.
- P389 real-target acceptance and final 31/31 decisions remain pending.
