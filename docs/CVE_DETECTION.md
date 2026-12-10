# Critical PHP CVE detection (CVE-2024-4577, CVE-2017-9841)

Vulnora detects two critical, PHP-specific CVEs. Both checks are
**detection only**. They use version, host and path evidence. They do not
send an exploit, an argument-injection string or a request body to a
vulnerable script, and they do not try to run code on the target. The report
therefore marks both as **potential** with exploitability **not established**:

> Detected by version/path evidence only; Vulnora does not attempt or confirm
> live exploitation of this CVE.

Live confirmation is left to the assessor, in a lab they are authorized to
test, outside the tool.

| | CVE-2024-4577 | CVE-2017-9841 |
|---|---|---|
| Component | PHP (php-cgi on Windows) | PHPUnit `Util/PHP/eval-stdin.php` |
| Weakness | CWE-78 OS command injection (argument injection) | CWE-94 code injection |
| OWASP Top 10 2025 | A05:2025 Injection | A05:2025 Injection |
| CVSS (NVD, v3.1) | 9.8 `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | 9.8 `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| Affected | PHP < 8.1.29, 8.2.x < 8.2.20, 8.3.x < 8.3.8, and all end-of-life 8.0 and older | PHPUnit < 4.8.28 and 5.x < 5.6.3 |
| Rule / vulnerability ID | `php-cve-2024-4577-detection` / `php.cve_2024_4577_php_cgi_argument_injection` | `php-cve-2017-9841-detection` / `php.cve_2017_9841_phpunit_eval_stdin` |
| Project area | R5 command execution | R5 code execution |

## CVE-2024-4577: PHP-CGI argument injection on Windows

**What the CVE is.** On Windows, Best-Fit code-page conversion can turn some
non-ASCII characters into a hyphen. When PHP runs as `php-cgi` in CGI mode,
request data can then be read as php-cgi command-line options. This bypasses
the old CVE-2012-1823 fix and leads to remote code execution.

**What Vulnora checks (no new requests).**

1. *Advisory record.* `intelligence/php-advisories.json` has a curated
   `CVE-2024-4577` entry with fixed releases 8.1.29 / 8.2.20 / 8.3.8, CWE,
   OWASP, CVSS and the unverified prerequisites. Any scan that observes an
   exact PHP version gets a version-only advisory row ("PHP-CGI advisory
   CVE-2024-4577"). `workflows/php-cgi-argument-injection-advisory.yaml` adds
   the matching read-only workflow observation.
2. *CVE detection finding.* A finding is raised only when **both** of these
   hold:
   - the exact disclosed PHP version is in the affected range (or on an
     end-of-life branch with no upstream fix), and
   - the host shows a Windows signal: a `Server` header naming Win32/Win64/
     Windows/IIS, a phpinfo `System` row of `Windows NT`, or a PHP diagnostic
     with a Windows drive-letter path.

   If phpinfo disclosed `Server API: CGI/FastCGI`, the evidence says so.

**What stays unverified, and is listed in the evidence.** Whether the query
string actually reaches php-cgi as arguments (direct CGI mode), the Windows
system code page, and vendor backports.

**Remediation.** Upgrade PHP to 8.1.29 / 8.2.20 / 8.3.8 or later and replace
end-of-life branches. Do not expose `php-cgi.exe` through CGI. Use PHP-FPM,
mod_php or a FastCGI handler that does not pass the query string as arguments.

## CVE-2017-9841: PHPUnit eval-stdin.php

**What the CVE is.** In affected PHPUnit releases, `eval-stdin.php` evaluates
the raw HTTP request body as PHP. If `vendor/` is web-reachable, this is
unauthenticated remote code execution.

**What Vulnora checks.**

- *Passive (always on).* If the crawl itself reached a
  `…/phpunit/…/Util/PHP/eval-stdin.php` URL with HTTP 2xx (for example through
  a directory listing), the path is recorded. Fixed releases also ship this
  file, so without a version the finding says the path alone is not proof.
- *Opt-in manifest check: `-component-manifests`.* This sends plain GET
  requests for two static Composer metadata files under the scan base:
  `vendor/composer/installed.json` and `composer.lock`. It reads the
  `phpunit/phpunit` version from them. These are JSON files. Nothing is
  executed and `eval-stdin.php` is **never** requested. Default scans do not
  send these requests, so existing request budgets are unchanged.

| Evidence | Result |
|---|---|
| Affected PHPUnit version in reachable metadata, or reachable eval-stdin.php with unknown version | critical **potential** CVE-2017-9841 finding |
| Fixed PHPUnit version in reachable metadata | low **observed** "development dependency web-reachable" (not the CVE) |
| No metadata and no crawled path | nothing reported |

**Remediation.** Remove PHPUnit from production (`composer install --no-dev`).
Keep `vendor/` outside the web root or deny HTTP access to it. Upgrade PHPUnit
to 4.8.28 / 5.6.3 or later.

## Example

```bash
vulnora scan -u http://127.0.0.1:8080/ -component-manifests -output scan.json
```

## References

- CVE-2024-4577: <https://nvd.nist.gov/vuln/detail/CVE-2024-4577>, <https://github.com/advisories/GHSA-vxpp-6299-mxw3>
- CVE-2017-9841: <https://nvd.nist.gov/vuln/detail/CVE-2017-9841>, <https://github.com/advisories/GHSA-r7c9-c69m-rph8>
