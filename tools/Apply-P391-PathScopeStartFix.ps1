$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$source = Join-Path $root 'internal\scanner\scanner.go'
$testSource = Join-Path $PSScriptRoot '..\internal\scanner\p391_path_scope_start_test.go'
$testDest = Join-Path $root 'internal\scanner\p391_path_scope_start_test.go'
if (-not (Test-Path -LiteralPath $source)) { throw "Missing scanner source: $source" }
if (-not (Test-Path -LiteralPath $testSource)) { throw "Missing regression test: $testSource" }
$before = [System.IO.File]::ReadAllText($source)
$old = 'return cfg.Scope == "host" || strings.HasPrefix(u.EscapedPath(), pathPrefix)'
$new = 'return cfg.Scope == "host" || u.EscapedPath() == target.EscapedPath() || strings.HasPrefix(u.EscapedPath(), pathPrefix)'
$count = ([regex]::Matches($before, [regex]::Escape($old))).Count
if ($count -eq 1) {
    $updated = $before.Replace($old, $new)
    [System.IO.File]::WriteAllText($source, $updated, (New-Object System.Text.UTF8Encoding($false)))
    Write-Host 'Applied exact-start-URL path scope repair.'
} elseif ($before.Contains($new)) {
    Write-Host 'Scanner repair already applied; skipping source rewrite.'
} else {
    throw 'Expected source expression not found. Source was not changed; send scanner.go for a precise repair.'
}
# The ZIP extraction already places the test in its destination; do not overwrite it.
Write-Host 'Run: go test ./internal/scanner -run TestP391PathScopeStartURLWithoutTrailingSlash -count=1'
