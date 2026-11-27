# Vulnora v0.93.1: SQL GET endpoint context and diagnostic evidence

This is an incremental update to v0.93, preserving the Go operator registry and YAML/JSON workflow execution architecture.

## Changes
- Attribute `generic-sql-get` parameter assessments to the actual candidate URL including its routing query (e.g. `page=user-info.php`), rather than the canonical query-free endpoint.
- Add `parameter_assessments[].evidence` with a sanitized baseline/control comparison: HTTP statuses, normalized response SHA-256 fingerprints, baseline stability, repeated true/false consistency, differential flag and request count. Raw response bodies, cookie values and SQL control strings are not serialized into this evidence record.
- Add a meaningful reason for negative or inconclusive results; classify invalid/unstable baselines as inconclusive.
- Add `form_context_limitations` when the discovered GET form includes sensitive fields or non-tested required fields that the value-free discovery engine cannot verify. Negative results with unresolved form context are inconclusive, not a proof of security.
- Preserve existing GET query values in control requests; add tests checking route preservation, diagnostics and secure negative cases.

## Scope and limitations
- Does not implement credential injection, external storage of form secrets, generic POST assessment, dynamic page normalization beyond existing input reflection removal, or SQL injection confirmation. Do not report `observed` as confirmed exploitability.
- An authenticated session cookie is NOT the same as a valid User Lookup form username/password pair. Password and hidden token values are intentionally not captured from HTML discovery.
- Run only against explicitly authorized lab targets with `-active`, a bounded `-max-requests`, and appropriate timeout.

## Validation
- `go test ./...`: passed
- `go vet ./...`: passed
- `GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -o vulnora.exe ./cmd/vulnora`: passed
- Local regression test: positive differential, secure negative, form route attribution, and evidence.

## Windows test
```powershell
.\vulnora.exe scan `
  -u "http://192.168.28.130/mutillidae/index.php?page=user-info.php" `
  -scope path -max-pages 1 -max-requests 16 -timeout 30s `
  -session-cookie-env VULNORA_MUTILLIDAE_COOKIE `
  -session-verify-url "http://192.168.28.130/mutillidae/" `
  -session-verify-marker "Logged In Admin" `
  -workflows .\workflows -workflow-ids generic-sql-get `
  -active -auto-probes=false -output .\mutillidae-v0931.json

$r = Get-Content .\mutillidae-v0931.json -Raw | ConvertFrom-Json
$r.status
$r.auth_status
$r.parameter_assessments | Format-List *
$r.stats
```
