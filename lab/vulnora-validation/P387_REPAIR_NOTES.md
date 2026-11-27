# P387 consolidated lab repairs — 26 November 2026

## Implemented

- R7: both the direct canary and bounded `../` controls now use files under the disposable PHP lab. The vulnerable endpoint resolves an approved marker file outside its intended `r7-allowed` directory; the secure endpoint rejects parent references. No arbitrary file reads are authorized.
- R3: the automatic-first harness supplies an exact loopback-only upload approval file. The existing Go upload operator performs fixed inert multipart accept/reject and pre/post retrieval checks. An R3 **observation** is emitted only when a previously absent inert marker becomes retrievable. No executable upload or code execution is claimed.
- R8: with an explicit `VULNORA_R8_LIFECYCLE_APPROVED=YES` gate, exact fixture discovery from the root scan permits existing isolated lifecycle verification against `/r8-session-fixture.php`; real scanner cookies and login sessions are never reused. This proves protected access/session controls, **not** an auth bypass or session vulnerability.
- Full go test ./... passed locally. Original R3 aggregate outcome names are preserved.

## Local results

Latest Linux controlled scan: completed, 8/9 positive URL matches, 0/7 negative URL matches, 43/80 active requests; independent lab verifier: 16 pass, 0 fail, 4 intentionally blocked. The ninth positive, R6, needs PHP `pdo_sqlite`, absent in this Linux runtime. A previous Windows run detected the SQL differential. Do not count 8/9 as a regression without matching runtime prerequisites.

## Windows validation

From the Vulnora root, build the Windows binary and execute once with a PHP build that has pdo_sqlite installed:

```powershell
go build -o vulnora.exe ./cmd/vulnora
php -m | findstr /I "pdo_sqlite"
py -3 .\lab\vulnora-validation\verify_lab.py --php "C:\php\php.exe" --output .\p387-fixture-controls.json
py -3 .\lab\vulnora-validation\scan_lab.py --php "C:\php\php.exe" --vulnora .\vulnora.exe --output-dir .\p387-results
```

Acceptance requires 9/9 positive URLs, 0/7 negative URLs, completed scan, request count <= 80 active, and review of observed effects. R8's session controls are *not* a vulnerability; R3 executable upload and R6 database proof remain separate acceptance questions. No release or mentor acceptance is asserted.
