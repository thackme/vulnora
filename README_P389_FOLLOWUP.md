# P389 — R2 / M2 follow-up PHP session-shutdown CVE patch (2026-11-27)

Official PHP source: https://github.com/php/php-src/security/advisories/GHSA-g3vh-838c-65v7 (published 2026-11-19). CVE-2026-129481 is an incomplete fix for CVE-2026-109619, affects PHP 8.3.0–8.3.36, 8.4.0–8.4.27 and 8.5.0–8.5.12, and is patched by 8.3.37, 8.4.28, 8.5.13.

Apply the files preserving project root paths. Existing 12/12 R2 tests and M5/P08 evidence gate files are untouched. Newly curated separate CVE and auto-discovered YAML version observation cannot assert memory corruption or RCE. PHP 8.2 does not have this specific session filename field. Original CVE-2026-109618 and CVE-2026-109619 remain unchanged; do not combine version thresholds.

Do not advance NVD refresh metadata manually. The patch updates curated-catalog updated_at only. No verified vendor backport or actual exploit is claimed.

Run in PowerShell at Vulnora root:

    go test ./internal/advisory ./internal/scanner ./internal/operations/advisoryops ./tools/advisoryaudit -count=1
    go run ./tools/advisoryaudit -php-versions 8.5.4,8.5.12,8.5.13 -output p389-r2-m2-followup-audit.json

Expected: 3 curated / 20 previously discovered (if catalog has not subsequently refreshed). PHP 8.5.12 fixed-range for original two CVEs; potential upstream exposure for CVE-2026-129481. PHP 8.5.13 fixed-range for all three. All exploitability not established.

Next native verification prerequisite: collect the actual PHP-FPM runtime version & binary image digest. The current Docker tag php:8.3-fpm-alpine is floating, not a pinned known-vulnerable image. Avoid OOM corruption triggers or unbounded payloads against shared or live services. Real memory/UAF claims require native instrumentation in a disposable isolated dedicated runtime and controlled differential proof.

CVSS: Official PHP project advisory published CVSS v4.0 9.2; catalog source is GHSA, not asserted to be an NVD-fetched rating.
