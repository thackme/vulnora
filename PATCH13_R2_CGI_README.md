# Vulnora v0.99.48 R2 CGI prerequisite integration — Patch 13

Overlay on the current Patch 12 + R3 form-hotfix project (backup first). Does not change roadmap or acceptance status.

## Opt-in execution

- Automatic discovery loads `r2-cgi-prerequisite.json` with the other YAML/JSON definitions.
- Without `-cgi-check-url`, its outcome is `not_assessed`, with no request.
- Explicit flag permits one plain, non-exploitative GET to **exact** `/php-cgi/php-cgi.exe`, only with private IPv4, HTTP, same origin/in scope, `-active`, `-authorize-lab`, and a finite request budget.
- Does not follow redirects, send request bodies, append query parameters, use cookies, or report response bodies.
- The separate `cgi_prerequisite` report section records status, classification and number of requests.
- HTTP 500 is **inconclusive**, not evidence of exploitation or of a specific guard. Independent server log review remains separate.

## Windows test (authorized host scope only)

```powershell
Remove-Item Env:VULNORA_R3_UPLOAD_APPROVED -ErrorAction SilentlyContinue
go test ./... -count=1
go vet ./...
go run ./cmd/vulnora scan `
  -u http://192.168.28.130/mutillidae/ `
  -scope host `
  -active -authorize-lab -auto-probes=false `
  -cgi-check-url http://192.168.28.130/php-cgi/php-cgi.exe `
  -max-pages 5 -max-requests 80 -timeout 45s `
  -output .\v09948-r2-cgi-bounded.json
$r = Get-Content .\v09948-r2-cgi-bounded.json -Raw | ConvertFrom-Json
$r.cgi_prerequisite | Format-List *
$r.workflow_outcomes | Where-Object id -eq r2-cgi-prerequisite | Format-List *
```

**Scope warning**: `-scope host` permits crawling beyond `/mutillidae/` on the same server. Use only if authorized for the entire host.

## Tests in prepared reconstruction

- `go vet ./...` passed.
- `go test ./internal/scanner -run 'TestCGIPrerequisite|TestV09948|TestMutillidae' -count=1` passed.
- `go test ./internal/operations/verification ./internal/workflow ./cmd/vulnora -count=1` passed.
- Full reconstructed test suite is **not clean**: an older GET-form SQL test expects testing that the later safety gate now correctly skips; a few fixture folders/PHP runtime fixtures are missing from the reconstructed snapshot. These are not CGI-test failures. Full regression must be run on your actual working copy after overlay.

This patch validates bounded CGI prerequisite behavior only; it does not establish PHP2Shell applicability or exploitation.
