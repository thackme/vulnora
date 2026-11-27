# Vulnora v0.56: Authenticated PHP Application Discovery

## Purpose
First non-fixture compatibility milestone: an explicitly authorized, low-impact authenticated HTML crawl on a private-IP lab application such as DVWA on Metasploitable.

## New command
`vulnora auth-discover -u http://192.168.189.128/dvwa/ -login-url http://192.168.189.128/dvwa/login.php -verify-url http://192.168.189.128/dvwa/index.php -authorize-lab -output dvwa-auth-discovery.json`

The command reads the login username and password from the `VULNORA_USERNAME` and `VULNORA_PASSWORD` environment variables. The username and password are never printed or included in the JSON report. Avoid passing credentials as command-line arguments.

## Behavior
- Requires explicit `-authorize-lab`, an HTTP private IPv4 or loopback target, and a target path scope.
- Supports a single traditional, server-rendered POST login form with `username`, `password`, optional hidden controls, and a submit input. No password spraying, guessing, or retries.
- Preserves PHP session cookies in a private in-memory cookie jar and validates access by separately fetching `-verify-url`.
- Crawls bounded same-origin, same-path HTML links after successful login (default 10 pages; maximum 20). Redirects leaving scope are rejected.
- Skips logout, setup, and security settings endpoints, and does not fetch CSS/image/JS URLs for assessment coverage.
- Emits `checked_urls`, `endpoints`, `forms`, and authentication outcome with no credential/cookie values and no vulnerability findings.
- No vulnerability probes, profile execution, or active assessment are performed by this command. The POST login is the only form submission.

## Limitations
- Authenticated crawl and the legacy `scan` command are separate in this release. Existing `scan` remains unchanged.
- HTML-only server-rendered forms; no JavaScript execution, complex login flows, MFA, SSO, or password-reset handling.
- Authentication confirmation is based on reaching a protected verification page without being redirected to or shown the recognizable login form. For custom applications this is preliminary and may require a stronger app-specific success assertion.
- Links with query strings are excluded from this first authenticated crawler, reducing risk of invoking state-changing GET links. This means authenticated parameter discovery is incomplete.
- The existing profile binding mapper retains its loopback-only restrictions; the new private-IP discovery report does not authorize active testing of DVWA.
- No claim of broad real-world compatibility or DVWA vulnerability detection from this release alone.

## Windows lab validation
Set environment variables in the same PowerShell process with `Read-Host` (do not place credentials in command history), then run the command below:

```powershell
$env:VULNORA_USERNAME = Read-Host 'DVWA username'
$pw = Read-Host 'DVWA password' -AsSecureString
$env:VULNORA_PASSWORD = [System.Net.NetworkCredential]::new('', $pw).Password
Remove-Variable pw

.\vulnora.exe auth-discover `
  -u http://192.168.189.128/dvwa/ `
  -login-url http://192.168.189.128/dvwa/login.php `
  -verify-url http://192.168.189.128/dvwa/index.php `
  -authorize-lab -max-pages 10 `
  -output dvwa-auth-discovery.json

Remove-Item Env:\VULNORA_USERNAME, Env:\VULNORA_PASSWORD
```

Only use credentials for your authorized, isolated Metasploitable DVWA lab. Inspect the report's `auth_status`, `pages`, and `forms` fields. `authenticated_verified` and multiple HTML pages are expected if login succeeds; a credential failure should be reported as an error, not as a successful crawl.

## Developer testing
Go regression suite, targeted authenticated crawler tests, static analysis, and Windows cross-compilation are run before release packaging. Windows DVWA validation is a separate user test.
