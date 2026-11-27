# Vulnora P389 — native PHP-FPM shutdown regression gate

This is a **separate laboratory stage**, not a Vulnora acceptance shortcut. The target is PHP's own `sapi/fpm/tests/ghsa-g3vh-838c-65v7.phpt` added in the PHP 8.3 branch by commit `e5f75febc8e5e843e298c254be11ba85d5109efe` for CVE-2026-129481.

Source advisory: https://github.com/php/php-src/security/advisories/GHSA-g3vh-838c-65v7
Fix/test commit: https://github.com/php/php-src/commit/e5f75febc8e5e843e298c254be11ba85d5109efe

## Execute in Windows PowerShell

Extract under `lab/p389-r2-native/` (distinct from `lab/p389-r2-compare`). Open this folder and run:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Run-P389-NativeGate.ps1
```

Requires Docker Desktop, Internet access during build, Linux x86_64 Docker, and sufficient build resources. Two debug/ASan PHP source builds may use substantial CPU, disk and time. Runtimes execute with `--network none`, limited memory, CPUs and PIDs; no host HTTP ports and no mounted Vulnora source. This does **not** stop or change existing lab containers. Logs are stored in `evidence/`.

## Evidence semantics

- PHP 8.3.37 upstream PHPT **PASS** is evidence that its worker-termination safety regression behaves as expected in the instrumented build.
- PHP 8.3.36 upstream PHPT **FAIL** may reflect the expected unpatched worker lifecycle, but inspect the PHPT difference and full log; failure by itself is not a demonstrated use-after-free.
- `AddressSanitizer: heap-use-after-free` with an attributable stack trace is direct native memory-safety evidence, not proof of RCE or generalized exploitability.
- Any `SKIP`, build failure, environmental failure, or inconclusive output must stay **review_required**, and must not be counted as a passing comparison.
- The upstream test is expected to be designed for a **fixed** runtime. It may not be stable under ASan on all systems; do not infer a negative result from absence of an ASan report.

**Scope limitation:** This verifies only CVE-2026-129481's specific interrupted-session-shutdown regression, not the two original PHP2Shell CVEs. It is an instrumented PHP **source build**, not proof about a deployment's vendor backports, compiler hardening or actual exploitability. The upstream test checks safe worker termination; the test alone cannot guarantee ASan fires on the old version.
