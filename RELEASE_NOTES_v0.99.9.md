# Vulnora v0.99.9 — PHP evidence reconciliation

- Reconcile exact version disclosures from existing response headers and recognized phpinfo headings. Compatible partial banners do not override an exact disclosure. Conflicts and unsupported version suffixes prevent exact advisory applicability assessment.
- Add version reconciliation observations to offline reports.
- Add contextual review guidance for disclosed upload, error display and session cleanup settings. No new requests or active probes.
- Preserve prior traversal, upload and runtime exploitability limitations. A canary response alone does not establish filesystem boundary crossing; enabled uploads do not establish unsafe upload behavior.

Windows validation (from the project root):

```powershell
go test ./... -count=1
go vet ./...
go build -o vulnora.exe ./cmd/vulnora
.\vulnora.exe scan -u "http://127.0.0.1:8080/" -scope path -max-pages 5 -advisories intelligence/php-advisories.json -output runtime-v0999.json
$r = Get-Content runtime-v0999.json -Raw | ConvertFrom-Json
$r.php_version_evidence | ConvertTo-Json -Depth 10
.\vulnora.exe evidence-report -inputs runtime-v0999.json -output evidence-runtime-v0999.json -markdown evidence-runtime-v0999.md -html evidence-runtime-v0999.html
```

Expected: exact consistent version only where observed; otherwise `not_assessed` or `inconclusive`. No exploitation claim. This is a source update, not a prebuilt executable.
