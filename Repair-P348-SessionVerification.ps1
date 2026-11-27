# Repair P348: allow in-scope anonymous login redirects while accepting 401/403 denial.
# Uses a guarded single replacement, backs up the currently patched source,
# runs focused and repository tests, and restores the pre-repair source on failure.
$ErrorActionPreference = 'Stop'
$repo = (Get-Location).Path
$path = Join-Path $repo 'internal\scanner\scanner.go'
if (-not (Test-Path -LiteralPath $path)) { throw "Missing $path. Run from the Vulnora repo root." }
$source = [IO.File]::ReadAllText($path)
$pattern = 'auth\.pathMatches\s*&&\s*anon\.pathMatches\s*&&\s*auth\.finalInScope\s*&&\s*anon\.finalInScope'
$hits = [regex]::Matches($source, $pattern)
if ($hits.Count -ne 1) { throw "Expected one P348 path condition; found $($hits.Count). No changes made." }
if ($source -notmatch 'anonStatusAcceptable\s*:=') { throw 'P348 anonymous-status fix not found. No changes made.' }
$replacement = 'auth.pathMatches && auth.finalInScope && anon.finalInScope'
$updated = [regex]::Replace($source, $pattern, $replacement)
$backup = "$path.p348-repair.bak"
if (Test-Path -LiteralPath $backup) { throw "Backup already exists: $backup. No changes made." }
Copy-Item -LiteralPath $path -Destination $backup -ErrorAction Stop
$encoding = New-Object System.Text.UTF8Encoding($false)
[IO.File]::WriteAllText($path, $updated, $encoding)
Write-Host "Patched: $path"
Write-Host "Backup:  $backup"
try {
    & gofmt -w $path
    if ($LASTEXITCODE -ne 0) { throw 'gofmt failed' }
    Write-Host "`n=== FOCUSED AUTHENTICATION REGRESSIONS ==="
    & go test ./internal/scanner -run 'TestV068VerifiedExternalSessionAndStaticExclusion|TestV0912AnonymousLoginRedirectIsValidNegativeControl|TestV09948R8AutomaticSessionCorrelation' -count=1
    if ($LASTEXITCODE -ne 0) { throw 'Focused scanner regressions failed' }
    Write-Host "`n=== ALL SCANNER TESTS ==="
    & go test ./internal/scanner -count=1
    if ($LASTEXITCODE -ne 0) { throw 'Scanner test suite failed' }
    Write-Host "`n=== COMPLETE REPOSITORY TESTS ==="
    & go test ./... -count=1
    if ($LASTEXITCODE -ne 0) { throw 'Repository test suite failed' }
    Write-Host "`nPASS: P348 repaired; existing Go tests passed."
    Write-Host 'Next: verify explicit 401/403/500 cases and rerun authenticated FPM integration.'
}
catch {
    Copy-Item -LiteralPath $backup -Destination $path -Force
    Write-Warning 'Repair failed a check. Restored pre-repair scanner.go from backup.'
    throw
}
