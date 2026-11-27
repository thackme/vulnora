P389 R2: PHP-FPM Direct Smoke Diagnostic (No CVE trigger)

Replace only:
  lab/p389-r2-native-uaf/asan-preflight.sh

Run from lab/p389-r2-native-uaf:
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Run-P389-ASan-Preflight.ps1

Reuses the existing ASan PHP 8.3.36 image; no builds or remote network.
Only replaces the FPM PHPT smoke stage with direct FPM configuration
validation, direct single-worker startup, and a single local Unix socket
FastCGI request. Distinct output: FPM_CONFIG_FAIL, FPM_START_FAIL,
FPM_REQUEST_FAIL, or FPM_SMOKE_PASS. The preceding CLI and canary checks
and all existing outer watchdog / artifact capture remain unchanged.
No vulnerability producer/consumer test is run. FPM failure is not UAF proof.

Read diagnostic output:
  Get-Content .\evidence\asan-preflight\fpm-smoke-output.txt -First 50
  Get-Content .\evidence\asan-preflight\sanitizer\fpm-smoke-exit.txt

This patch is statically syntax-checked, not executed under Windows Docker.
