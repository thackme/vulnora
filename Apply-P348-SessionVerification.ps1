# P348: targeted, guarded fix for anonymous 401/403 session verification.
# Run from the Vulnora repository root using Windows PowerShell or PowerShell 7.
$ErrorActionPreference = 'Stop'
$path = Join-Path (Get-Location) 'internal\scanner\scanner.go'
if (-not (Test-Path -LiteralPath $path)) { throw "Not found: $path. Run from the Vulnora project root." }

$source = [System.IO.File]::ReadAllText($path)
$old = @'
          verified := auth.requestOK && anon.requestOK && auth.pathMatches && anon.finalInScope &&
                  auth.bodyReadOK && anon.bodyReadOK &&
                  auth.status >= 200 && auth.status < 300 && anon.status >= 200 && anon.status < 300 &&
                  authMarker && !anonMarker
'@
# Match logical code across tabs/spaces without relying on the line's indentation.
$pattern = '(?m)^[ \t]*verified := auth\.requestOK && anon\.requestOK && auth\.pathMatches && anon\.finalInScope &&\r?\n[ \t]*auth\.bodyReadOK && anon\.bodyReadOK &&\r?\n[ \t]*auth\.status >= 200 && auth\.status < 300 && anon\.status >= 200 && anon\.status < 300 &&\r?\n[ \t]*authMarker && !anonMarker'
$matches = [regex]::Matches($source, $pattern)
if ($matches.Count -ne 1) { throw "Expected exactly one original session-verification condition; found $($matches.Count). No changes made." }

$replacement = @'
        // A protected resource may correctly deny anonymous access with 401/403.
        // Still require both HTTP transactions to complete, the same in-scope
        // verification path, readable bodies, and cookie-dependent marker proof.
        anonStatusAcceptable := (anon.status >= 200 && anon.status < 300) ||
            anon.status == http.StatusUnauthorized || anon.status == http.StatusForbidden
        verified := auth.requestOK && anon.requestOK &&
            auth.pathMatches && anon.pathMatches &&
            auth.finalInScope && anon.finalInScope &&
            auth.bodyReadOK && anon.bodyReadOK &&
            auth.status >= 200 && auth.status < 300 && anonStatusAcceptable &&
            authMarker && !anonMarker
'@
$updated = [regex]::Replace($source, $pattern, [System.Text.RegularExpressions.MatchEvaluator]{ param($match) $replacement })
$backup = "$path.p348.bak"
if (Test-Path -LiteralPath $backup) { throw "Backup already exists ($backup); refusing to overwrite." }
Copy-Item -LiteralPath $path -Destination $backup -ErrorAction Stop
$encoding = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($path, $updated, $encoding)
Write-Host "Patched: $path"
Write-Host "Backup:  $backup"

& gofmt -w $path
if ($LASTEXITCODE -ne 0) { throw 'gofmt failed; restore the .p348.bak file.' }
Write-Host 'Running scanner tests...'
& go test ./internal/scanner -count=1
if ($LASTEXITCODE -ne 0) { throw 'Scanner tests failed. Review the change before proceeding.' }
Write-Host 'Running full repository tests...'
& go test ./... -count=1
if ($LASTEXITCODE -ne 0) { throw 'Repository tests failed. Review the change before proceeding.' }
Write-Host 'PASS: P348 code patch and existing test suite completed.'
Write-Host 'NEXT: Add explicit 401/403/500/timeout regression cases, then rerun P344.'
