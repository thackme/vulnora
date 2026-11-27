param(
    [string]$ProjectDirectory = (Get-Location).Path,
    [string]$OutputPrefix = 'unified-evidence-v089',
    [switch]$SkipManual
)
$ErrorActionPreference = 'Stop'
$names = @(
 'dvwa-low-v085.json', 'dvwa-high-v085.json',
 'dvwa-xss-low-v086.json', 'dvwa-xss-high-v086.json',
 'dvwa-fi-low-v086.json', 'dvwa-fi-high-v086.json',
 'command-vulnerable-v086.json', 'command-secure-v086.json',
 'loose-vulnerable-v086.json', 'loose-secure-v086.json',
 'deser-vulnerable-v086.json', 'deser-secure-v086.json',
 'dvwa-command-low-v0881.json', 'dvwa-command-high-v0881.json',
 'dvwa-xss-browser-low-v089.json', 'dvwa-xss-browser-high-v089.json'
)
$exe = Join-Path $ProjectDirectory 'vulnora.exe'
if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { throw "Missing executable: $exe" }
$paths = @()
$missing = @()
foreach ($n in $names) {
    $p = Join-Path $ProjectDirectory $n
    if (Test-Path -LiteralPath $p -PathType Leaf) { $paths += $p } else { $missing += $n }
}
if ($missing.Count -gt 0) {
    throw "Missing $($missing.Count) required report(s):`n$($missing -join [Environment]::NewLine)`nNo aggregation performed."
}
$manualPath = Join-Path $ProjectDirectory 'examples\manual_xss_operator_v0871.json'
if (-not $SkipManual -and -not (Test-Path -LiteralPath $manualPath -PathType Leaf)) {
    throw "Manual evidence file missing: $manualPath (or rerun with -SkipManual)"
}
$jsonPath = Join-Path $ProjectDirectory "$OutputPrefix.json"
$mdPath = Join-Path $ProjectDirectory "$OutputPrefix.md"
$args = @('evidence-report', '-inputs', ($paths -join ','), '-output', $jsonPath, '-markdown', $mdPath)
if (-not $SkipManual) { $args += @('-manual-xss', $manualPath) }
& $exe @args
if ($LASTEXITCODE -ne 0) { throw "Vulnora evidence-report failed with exit code $LASTEXITCODE" }
if (-not (Test-Path -LiteralPath $jsonPath -PathType Leaf)) { throw "Expected output missing: $jsonPath" }
$r = Get-Content -LiteralPath $jsonPath -Raw | ConvertFrom-Json
if (@($r.sources).Count -ne 16) { throw "Expected 16 source reports, got $(@($r.sources).Count)" }
# Identity overview only. Does not alter the source-classified confirmations in Vulnora's report.
# Use full endpoint, security level, parameter, and category to prevent cross-target/level merging.
$groups = @($r.confirmed_findings | Group-Object -Property {
    $e = $_
    @($e.category, $e.endpoint, $e.parameter, $e.security_level) -join [char]31
})
$overview = @()
foreach ($g in $groups) {
    $entries = @($g.Group)
    $overview += [pscustomobject]@{
        category = $entries[0].category
        endpoint = $entries[0].endpoint
        parameter = $entries[0].parameter
        security_level = $entries[0].security_level
        evidence_records = $entries.Count
        sources = @($entries | ForEach-Object { $_.source_file } | Sort-Object -Unique)
        classifications = @($entries | ForEach-Object { $_.classification } | Sort-Object -Unique)
    }
}
$overviewPath = Join-Path $ProjectDirectory "$OutputPrefix-instances.json"
$overview | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $overviewPath -Encoding UTF8
Write-Host ''
Write-Host 'Evidence consolidation completed:'
Write-Host "  Sources: $(@($r.sources).Count)"
Write-Host "  Confirmed evidence records: $(@($r.confirmed_findings).Count)"
Write-Host "  Identity groups (category + endpoint + parameter + level): $($groups.Count)"
Write-Host "  Potential: $(@($r.potential_findings).Count)"
Write-Host "  Negative controls: $(@($r.negative_controls).Count)"
Write-Host "  Manual: $(@($r.manual_evidence).Count)"
Write-Host "  JSON: $jsonPath"
Write-Host "  Markdown: $mdPath"
Write-Host "  Instance overview: $overviewPath"
Write-Warning 'Identity groups are an inventory aid, NOT a deduplicated vulnerability count. HTML reflection, browser execution, and independent proofs retain separate classifications.'
