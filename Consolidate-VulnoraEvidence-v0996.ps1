param(
    [string]$ProjectDirectory = (Get-Location).Path,
    [string]$OutputPrefix = 'evidence-consolidated-v0996',
    [string[]]$AdditionalReports = @(),
    [string]$RuntimeReport = 'runtime-v0992.json',
    [switch]$AllowMissing,
    [string]$ManualEvidence
)
$ErrorActionPreference = 'Stop'
$names = @(
    'fi-vulnerable-v095.json', 'fi-secure-v095.json',
    'command-vulnerable-v0961.json', 'command-secure-v0961.json',
    'traversal-positive-v0993.json', 'traversal-secure-v0993.json',
    $RuntimeReport,
    'dvwa-low-v085.json', 'dvwa-high-v085.json',
    'dvwa-xss-low-v086.json', 'dvwa-xss-high-v086.json',
    'dvwa-fi-low-v086.json', 'dvwa-fi-high-v086.json',
    'dvwa-command-low-v0881.json', 'dvwa-command-high-v0881.json',
    'dvwa-xss-browser-low-v089.json', 'dvwa-xss-browser-high-v089.json',
    'loose-vulnerable-v086.json', 'loose-secure-v086.json',
    'deser-vulnerable-v086.json', 'deser-secure-v086.json',
    'mutillidae-traversal-v094.json', 'mutillidae-sql-auth-v090.json',
    'php-upload.json', 'php-upload-secure.json',
    'auth-session-v065.json', 'session-report.json', 'session-rotation.json',
    'session-expiry.json', 'session-reuse.json', 'session-issue.json',
    'absolute-timeout.json', 'idle-timeout.json', 'authorization-decision-report.json'
) + $AdditionalReports
$exe = Join-Path $ProjectDirectory 'vulnora.exe'
if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { throw 'Build vulnora.exe first.' }
if ($OutputPrefix -notmatch '^[a-zA-Z0-9_-]+$') { throw 'OutputPrefix must be a simple filename prefix.' }
$paths = @(); $missing = @()
foreach ($name in $names) {
    $p = Join-Path $ProjectDirectory $name
    if (Test-Path -LiteralPath $p -PathType Leaf) {
        $full = (Resolve-Path -LiteralPath $p).Path
        if ($full.Contains(',')) { throw 'Report paths cannot contain commas.' }
        if ($paths -notcontains $full) { $paths += $full }
    } else { $missing += $name }
}
if ($missing.Count) {
    Write-Warning ('Missing reports (not assessed): ' + ($missing -join ', '))
    if (-not $AllowMissing) { throw 'Supply missing reports or explicitly use -AllowMissing.' }
}
if (-not $paths.Count) { throw 'No reports available.' }
$json = Join-Path $ProjectDirectory "$OutputPrefix.json"
$md = Join-Path $ProjectDirectory "$OutputPrefix.md"
$html = Join-Path $ProjectDirectory "$OutputPrefix.html"
$manifest = Join-Path $ProjectDirectory "$OutputPrefix-manifest.json"
foreach ($p in @($json,$md,$html,$manifest)) {
    if (Test-Path -LiteralPath $p) { throw "Output exists: $p. Choose another OutputPrefix." }
}
$cliArgs = @('evidence-report','-inputs',($paths -join ','),'-output',$json,'-markdown',$md,'-html',$html)
if ($ManualEvidence) { $cliArgs += @('-manual-xss',$ManualEvidence) }
& $exe @cliArgs
if ($LASTEXITCODE -ne 0) { throw "Aggregation failed: $LASTEXITCODE" }
$r = Get-Content -LiteralPath $json -Raw | ConvertFrom-Json
if (@($r.sources).Count -ne $paths.Count) { throw 'Source count mismatch.' }
foreach ($p in @($json,$md,$html)) { if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { throw "Output missing: $p" } }
[pscustomobject]@{
    mode = 'offline_aggregation_no_network'
    included = @($paths | ForEach-Object { Split-Path $_ -Leaf })
    missing = @($missing)
    summary = $r.summary
    manual_evidence_supplied = [bool]$ManualEvidence
} | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $manifest -Encoding UTF8
Write-Host "Consolidated $($paths.Count) source reports; missing: $($missing.Count)."
Write-Host "HTML: $html"
Write-Host "Manifest: $manifest"
