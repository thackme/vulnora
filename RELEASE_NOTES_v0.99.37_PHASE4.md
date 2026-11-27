# Vulnora v0.99.37 — Phase 4: Controlled PHP Acceptance Coverage

## Completed engineering deliverable

New `tools/labacceptance` and isolated `lab/acceptance-public` / `lab/acceptance-private` PHP fixtures. The bounded runner tests five previously review-required areas against a purpose-built local PHP application with vulnerable **and** secure controls, preserving a precise account of what was and was not established.

- **R2**: inspect actual PHP SAPI and version with a working HTTP request. This is **configuration visibility**, not CGI injection, stale worker state, arbitrary memory access, or PHP2Shell.
- **R3**: upload fixed inert text, retrieve it from web-accessible storage, confirm removal; ensure secure path does not publish it; upload fixed benign PHP `echo` code, observe server-side execution and cleanup; confirm the secure path rejects PHP uploads. No arbitrary PHP upload or general deployment protections are established.
- **R4**: controlled PHP deserialization `__wakeup` marker on positive endpoint, absence on secure `allowed_classes=false` endpoint. No gadget-chain compromise is claimed.
- **R7**: actual filesystem read of a *fixed canary located outside the HTTP document root*, contrasted with HTTP 403 on secure endpoint. No arbitrary file read capability is claimed.
- **R8**: anonymous role access denied; session cookie HttpOnly / SameSite=Lax; viewer role allowed to viewer route but denied to admin route. No real-site RBAC generalization is claimed.

The CLI requires `-authorize-lab`, enforces the literal IP `127.0.0.1`, HTTP only, explicit port, no path or userinfo, disables redirect following and proxies, uses fixed harmless markers, caps responses to 8 KiB, and limits all HTTP requests to 22. The fixture is only suitable for the loopback PHP CLI server. Do not deploy it to a public server.

## Usage on Windows (two PowerShell terminals)

Terminal 1 (from the Vulnora repository root):

```powershell
php -S 127.0.0.1:18098 -t .\lab\acceptance-public
```

Terminal 2:

```powershell
go test ./... -count=1
go vet ./...
go run ./tools/labacceptance -base http://127.0.0.1:18098 -authorize-lab -output coverage-v09937-phase4.json
$r = Get-Content .\coverage-v09937-phase4.json -Raw | ConvertFrom-Json
$r.decision
$r.checks | Format-Table id,requirement,status,http_requests -AutoSize
$r.limitations
```

Stop the PHP server with Ctrl+C after running. **Do not** use the PHP server bound to `0.0.0.0`. Do not point the lab acceptance tool at DVWA or any arbitrary remote host; it is specifically for this isolated fixture.

Expected fixture-only result: `passed_scoped`, 9 checks, 22/22 requests. Both Windows and Linux tests require PHP available on PATH for live fixture execution; the Go test skips the PHP-dependent integration test if PHP is not installed.

## Engineering validation in development environment

- Full `go test ./... -count=1`: passed
- `go vet ./...`: passed
- Windows AMD64 cross-build of acceptance CLI: passed
- Native local PHP server 9-check run: `passed_scoped` / 22 requests
- Explicit unsafe-target and budget tests: passed

## Explicit remaining acceptance gaps (must NOT be marked complete)

- R2: Memory state / CGI exploitability require suitable, authorized environments and stronger evidence. No PHPShell/PHP2Shell exploitability claim.
- R3/R4/R7/R8: Private lab success does not establish the same controls in an arbitrary real deployment. Test actual approved deployments separately.
- All four original unrated findings still require documented and approved severity reviews.
- Real-world PHP compatibility, general-purpose multi-vulnerability chains, and mentor approval remain outstanding; previous v0.99.36 acceptance status must stay `review_required` until evidence is reconciled.
