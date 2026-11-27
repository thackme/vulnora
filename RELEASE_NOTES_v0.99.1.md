# Vulnora v0.99.1 — PHP advisory intelligence updater

Adds an explicit metadata-only NVD CVE API 2.0 refresh, scoped to the PHP runtime CPE. Requests use a rolling 90-day modification window, a 30-second timeout, a bounded response, and no redirects. The refresh refuses incomplete responses and preserves existing cached data on failure. Previously discovered records are retained by CVE identifier; curated records take precedence. Newly discovered records are not assessed until reviewed, and never become confirmed findings just because NVD lists them. Rejected discovered entries are not evaluated. The cache records the last successful refresh separately from the curated database date.

NVD may not yet have CPE-tagged newly published CVEs; this is not a complete intelligence feed. A gap longer than 90 days can miss changes. Review vendor advisories and existing curated records independently. NVD data is provided by NIST; this project is not endorsed by NIST. https://nvd.nist.gov/developers/vulnerabilities

## Windows validation

```powershell
go test ./... -count=1
go vet ./...
go build -o vulnora.exe ./cmd/vulnora
.\vulnora.exe advisory-update
.\vulnora.exe advisory-update
.\vulnora.exe advisory-check -php-version 8.2.12 -output advisories-v0991.json
```

The second refresh should report `updated=false` within 24 hours. `-force` ignores freshness. Internet access is required only for the explicit update; normal scanning and offline advisory evaluation do not refresh the feed. Keep the database under `intelligence/php-advisories.json` and back it up if desired.

For periodic refresh, configure Windows Task Scheduler to run `vulnora.exe advisory-update` daily, using the project directory as Start in; do not configure concurrent runs against the same database. The scheduler is not installed automatically. If NVD is unavailable, keep the prior cache and review the failure; do not treat a failed refresh as success.

Validation status: source regression test supplied; Go compilation, live NVD request and Windows replacement behavior must be validated on the target machine. This release does not add invasive runtime probing or change scanner authorization.
