# Vulnora v0.3: Authenticated crawling and scope control

## New
- `-scope host|path`: default `host` preserves previous behavior. `path` keeps crawled links, redirects, forms, and rule probes within the target's directory.
- `-cookie`: sends an existing, authorized HTTP Cookie header value on scan requests. No automatic login, CSRF handling, or credential storage.
- `auth_status`: `not-configured`, `login-page-observed`, `login-page-observed-with-cookie`, or `cookie-supplied-unverified`. This is a heuristic, never proof that a session is valid.
- `stats.auth_redirects`: count of crawled pages that look like login pages (including redirected destinations).
- Tests for cookie handling, path scope, and authentication observations.

## Examples (Windows PowerShell)

```powershell
go test ./...
go build -o vulnora.exe ./cmd/vulnora
.\vulnora.exe scan -u http://192.168.189.128/dvwa/ -scope path -max-pages 20 -timeout 10s -output dvwa-report.json
```

For an authenticated **local test only**, supply a test session cookie:

```powershell
.\vulnora.exe scan -u http://192.168.189.128/dvwa/ -scope path -cookie 'PHPSESSID=YOUR_LAB_SESSION; security=low' -max-pages 20 -output dvwa-auth.json
```

**Security:** command-line cookie arguments can be visible in terminal history/process listings. Use only test accounts, never production credentials. The cookie is not written to reports. A secure secret-input mechanism is planned.

## Limitations
- The path-scoped target `/dvwa/` excludes root-level probes like `/phpinfo.php`; host scope is required for them. In both modes, probes are separated from crawled pages.
- No automatic login, JavaScript rendering, or CSRF token negotiation.
- Login-page detection is heuristic and can misclassify login-themed pages.
- Current findings remain `potential`; exploitability verification will come in a later release.
- HTTP request count counts logical client requests, not every network request taken during redirects.
