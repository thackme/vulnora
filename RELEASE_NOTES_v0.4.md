# Vulnora v0.4: Initial verification checks

This release extends v0.3; it does not attempt exploitation or make claims of remote code execution.

## Changes
- Added PHP configuration page verification: if a crawled HTTP 200 HTML page has **PHP Version** and **phpinfo()** or **PHP Credits** markers, report `phpinfo-verified` as `confirmed` *exposure*.
- Added **opt-in** limited benign GET reflection probing with `-active`. Up to 20 extra requests vary one discovered non-sensitive GET parameter with a random marker. A reflected marker is only `potential` and does **not** establish XSS or script execution.
- Added `active_requests` to report statistics.
- Ignore empty parameter names in endpoint parameter lists.
- Added regression tests for phpinfo validation, reflection classification and scope enforcement.
- Kept v0.3 `-scope`, `-cookie`, `-rules`, `-max-pages`, `-timeout` and JSON report support.

## Limitations and safety
- Authentication status remains heuristic; seeing a login page does not prove the current cookie failed.
- No POST submission, SQLi exploitation, LFI payloads, browser-based XSS confirmation, or runtime-CVE validation in this release.
- `-active` is for authorized lab systems only. Always use `-scope path` to restrict target paths where needed.
- The CLI cookie argument may be saved in PowerShell command history: do not screenshot or share live cookies.
- The Go module still uses placeholder `github.com/YOUR_USERNAME/php-assessment` until you decide to publish; local builds work without replacing it.
- JSON rules and programmatic modules remain separate; simple rule files cannot express every type of vulnerability.
