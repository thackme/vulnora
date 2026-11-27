# Vulnora v0.99.8

Passive runtime configuration assessment extracts eight allowlisted, non-secret settings from already acquired phpinfo-style responses. It reports local/master values, missing or ambiguous disclosures, and explicit interpretation limits alongside existing SAPI and CVE advisory observations. No extra network requests, resource exhaustion, worker-state manipulation, or active runtime testing are introduced. Advisory applicability remains independent of disclosed configuration; no exploitation claim is inferred.

## Windows acceptance

Extract over v0.99.7, preserve existing reports and advisory database, and run:

```powershell
go test ./... -count=1
go vet ./...
go build -o vulnora.exe ./cmd/vulnora
.\vulnora.exe scan -u "http://127.0.0.1:8080/" -scope path -max-pages 5 -advisories intelligence/php-advisories.json -output runtime-v0998.json
$r = Get-Content runtime-v0998.json -Raw | ConvertFrom-Json
$r.php_runtime_evidence | ConvertTo-Json -Depth 10
.\vulnora.exe evidence-report -inputs runtime-v0998.json -output evidence-runtime-v0998.json -markdown evidence-runtime-v0998.md -html evidence-runtime-v0998.html
```

Use the existing isolated PHP lab. The actual observed values depend on its configuration. Missing values must remain not_assessed; invalid or repeated rows must be inconclusive. Configuration observations must never increase confirmed finding counts. Existing reports remain valid and unchanged.

The primary runtime requirement remains partial: no worker-state, memory corruption, upload-progress vulnerability or CGI argument injection is confirmed by this release.
