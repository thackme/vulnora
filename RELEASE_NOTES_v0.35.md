# Vulnora v0.35: Browser-verified XSS (controlled lab)

- Added `verify.browser_xss_execution` to validate actual DOM changes in a real headless Chromium/Chrome/Edge browser; reflection alone cannot confirm XSS.
- Only the exact bundled harmless canary script against IP-loopback `/xss-vulnerable.php` or `/xss-secure.php` on local ports 8080 or 18935 is permitted.
- Added vulnerable and output-encoded PHP fixtures and JSON workflows.
- Browser executable is a local prerequisite; automatic binary discovery checks PATH and standard Windows Chrome/Edge locations. Override with `VULNORA_BROWSER_BIN`.
- Browser requests happen in a separate ephemeral profile and are NOT included in HTTP scanner request counters; Chrome/Edge may make additional internal requests. No remote target browser automation is enabled.
- Tested on localhost using Chromium. No real-world XSS claims outside controlled fixtures.
