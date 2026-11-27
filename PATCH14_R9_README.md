# Vulnora v0.99.48 — Patch 14: R9 anonymous PHPinfo verification

This patch is incremental to Patch 13. Extract the archive into the existing Vulnora project root, preserving relative paths. Back up changed files before overwriting.

## Files changed
- `workflows/phpinfo.json`: uses fixed anonymous `http.request` and `response.phpinfo_public` signature operation.
- `internal/operations/response/phpinfo_public.go`: new HTML, HTTP 200, SAPI and PHPinfo-marker check; ignores response contents in exported diagnostics.
- `internal/operations/response/register.go`: registers operator.
- `internal/workflow/workflow.go`: limits operation to exact two-step R9 definition.
- `internal/scanner/scanner.go`: disables redirects and inherited cookie jars for anonymous request context, emits workflow parameter assessment, sets confirmed finding only after verification.
- `internal/scanner/v09948_phpinfo_public_test.go`: dedicated tests.

## Validation performed on supplied source snapshot
- `go test ./internal/scanner -run 'TestPatch14|TestV061|TestScopeSkipAndRelativeWorkflow' -count=1` PASS
- `go test ./internal/operations/response -count=1` PASS
- `go vet ./...` PASS
- `go build ./cmd/vulnora` PASS
- Full historical suite NOT certified from the uploaded source-only ZIP: several older tests rely on omitted directories (`checks`, `examples`, `intelligence`). An older `v066` policy assertion also failed in this partial reconstruction.

## Live read-only R9 retest
```powershell
go run ./cmd/vulnora scan `
  -u http://192.168.28.130/mutillidae/ `
  -scope path `
  -auto-probes=false `
  -max-pages 10 -max-requests 80 -timeout 45s `
  -output .\v09948-r9-public-patch14.json

$r = Get-Content .\v09948-r9-public-patch14.json -Raw | ConvertFrom-Json
$r.parameter_assessments | Where-Object { $_.workflow -eq 'phpinfo-workflow' } | Format-List *
$r.findings | Where-Object { $_.detected_by -contains 'phpinfo-workflow' -or $_.rule_id -eq 'phpinfo-workflow' } | Format-List *
$r.workflow_outcomes | Where-Object { $_.id -eq 'phpinfo-workflow' } | Format-List *
```

Expected on the independently confirmed publicly accessible Mutillidae instance: `parameter_assessments` outcome `public_exposure_confirmed`, and a consolidated `confirmed` PHP configuration disclosure finding (no PHP execution claim). Note: `workflow_outcomes` uses `result_observed` for any finding; inspect parameter outcomes for finer disposition.

If public endpoint redirects, is denied, or lacks signatures, no new `phpinfo-workflow` confirmed finding is produced. Existing crawl findings may still reflect exposure observed under a separately authenticated crawler context; do not equate those with public access.

This patch does not finalize severity/exploitability (v0.99.49), replace other R1–R9 requirements, or close v0.99.48 Track A/Track B.
