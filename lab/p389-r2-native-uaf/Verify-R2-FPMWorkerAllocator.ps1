# One-time, non-destructive worker environment verification for the existing
# PHP 8.3.36 system-allocator R2 probe. Original shell script is restored.
param()
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$source = Join-Path $here 'r2-direct-uaf.sh'
$runner = Join-Path $here 'Run-P389-R2-SystemAllocator.ps1'
$evidence = Join-Path $here 'evidence\r2-system-allocator-8.3.36'
if (-not (Test-Path $source)) { throw "Missing: $source" }
if (-not (Test-Path $runner)) { throw "Missing: $runner" }
$originalBytes = [IO.File]::ReadAllBytes($source)
$utf8 = New-Object System.Text.UTF8Encoding($false)
$original = $utf8.GetString($originalBytes)
# Both markers run in the PHP-FPM worker, not the Docker shell or PHP CLI.
# They store only worker PID and the value of the single named test variable.
$identityAnchor = "if (`$mode === 'identity') { echo 'worker=' . getmypid(); return; }"
$consumerAnchor = "if (`$mode === 'consumer') {"
if (-not $original.Contains($identityAnchor) -or -not $original.Contains($consumerAnchor)) {
    throw 'Source differs from the tested direct-FPM harness; no files changed.'
}
$identityNew = "if (`$mode === 'identity') { r2stage('allocator_identity pid=' . getmypid() . ' value=' . (getenv('USE_ZEND_ALLOC') === false ? 'unset' : getenv('USE_ZEND_ALLOC'))); echo 'worker=' . getmypid(); return; }"
$consumerNew = "if (`$mode === 'consumer') {`n    r2stage('allocator_consumer pid=' . getmypid() . ' value=' . (getenv('USE_ZEND_ALLOC') === false ? 'unset' : getenv('USE_ZEND_ALLOC')));"
if ($original.Contains('allocator_identity pid=') -or $original.Contains('allocator_consumer pid=')) {
    throw 'Allocator markers are already present. Refusing to instrument twice.'
}
$modified = $original.Replace($identityAnchor, $identityNew).Replace($consumerAnchor, $consumerNew)
if ($modified -eq $original) { throw 'No source modification applied.' }
$runnerExit = -1
try {
    [IO.File]::WriteAllText($source, $modified, $utf8)
    Write-Host 'Running existing bounded R2 probe with temporary worker-only environment markers.'
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $runner -PHPVersion 8.3.36
    $runnerExit = $LASTEXITCODE
} finally {
    [IO.File]::WriteAllBytes($source, $originalBytes)
    Write-Host 'Original r2-direct-uaf.sh restored.'
}
$reportPath = Join-Path $evidence 'r2-direct-result.json'
$requestsPath = Join-Path $evidence 'artifacts\requests.txt'
$lifecyclePath = Join-Path $evidence 'artifacts\sessions\lifecycle.log'
$report = if (Test-Path $reportPath) { Get-Content -Raw $reportPath | ConvertFrom-Json } else { $null }
$requests = if (Test-Path $requestsPath) { [IO.File]::ReadAllText($requestsPath) } else { '' }
$lifecycle = if (Test-Path $lifecyclePath) { [IO.File]::ReadAllText($lifecyclePath) } else { '' }
$id = [regex]::Match($requests, '(?m)^IDENTITY.*worker=(\d+)')
$consumer = [regex]::Match($requests, '(?m)^CONSUMER.*consumer_worker=(\d+)')
$identityMarker = [regex]::Match($lifecycle, '(?m)^allocator_identity pid=(\d+) value=([^\r\n]+)')
$consumerMarker = [regex]::Match($lifecycle, '(?m)^allocator_consumer pid=(\d+) value=([^\r\n]+)')
$valid = $null -ne $report -and $report.valid_run -eq $true -and $runnerExit -eq 0
$idMatches = $id.Success -and $identityMarker.Success -and $id.Groups[1].Value -eq $identityMarker.Groups[1].Value
$consumerMatches = $consumer.Success -and $consumerMarker.Success -and $consumer.Groups[1].Value -eq $consumerMarker.Groups[1].Value
$verified = $valid -and $idMatches -and $consumerMatches -and $identityMarker.Groups[2].Value -eq '0' -and $consumerMarker.Groups[2].Value -eq '0'
$status = if (-not $valid) { 'probe_inconclusive' } elseif ($verified) { 'fpm_worker_allocator_verified' } else { 'fpm_worker_allocator_not_verified' }
$result = [ordered]@{
    status = $status
    php_version = '8.3.36'
    valid_probe = [bool]$valid
    identity_worker_matches = [bool]$idMatches
    consumer_worker_matches = [bool]$consumerMatches
    identity_worker_allocator = if ($identityMarker.Success) { $identityMarker.Groups[2].Value } else { $null }
    consumer_worker_allocator = if ($consumerMarker.Success) { $consumerMarker.Groups[2].Value } else { $null }
    native_uaf_evidence = if ($null -ne $report) { $report.native_uaf_evidence } else { 'not_assessed' }
    note = 'Worker getenv verification only; not proof of UAF.'
}
$output = Join-Path $evidence 'fpm-worker-allocator-verification.json'
[IO.File]::WriteAllText($output, (ConvertTo-Json -InputObject $result -Depth 4), $utf8)
Write-Host '--- PHP-FPM worker environment verification ---'
Write-Host (ConvertTo-Json -InputObject $result -Depth 4)
Write-Host "Saved: $output"
