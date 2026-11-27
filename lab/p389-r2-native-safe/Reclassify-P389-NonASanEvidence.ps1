# Reclassifies saved logs WITHOUT Docker, builds, or rerunning PHP regression.
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$evidence = Join-Path $here 'evidence'
$summary = Join-Path $evidence 'nonasan-results.json'
if (-not (Test-Path $summary)) { throw "Missing existing evidence: $summary" }
# Windows PowerShell 5.1 may return a JSON array as a SINGLE nested array
# when ConvertFrom-Json is used in a pipeline. Parse directly, then unwrap.
$parsed = ConvertFrom-Json -InputObject (Get-Content -Raw -Path $summary)
if ($null -eq $parsed) { throw "Empty evidence: $summary" }
if ($parsed -is [System.Array]) {
    $records = @($parsed)
} elseif ($parsed.PSObject.Properties.Name -contains 'results') {
    $records = @($parsed.results)
} else {
    $records = @($parsed)
}
while ($records.Count -eq 1 -and $records[0] -is [System.Array]) {
    $records = @($records[0] | ForEach-Object { $_ })
}
if ($records.Count -ne 2) {
    throw "Expected exactly 2 version records, got $($records.Count). Inspect $summary; no tests have been rerun."
}
foreach ($record in $records) {
    $p = Join-Path $evidence ("nonasan-{0}.log" -f $record.version)
    if (-not (Test-Path $p)) { throw "Missing saved regression log: $p" }
    $raw = Get-Content -Raw $p
    # Check positive and negative controls, not merely exit status.
    $isPass = ($raw -match '(?m)\bPASS\s+FPM:') -and
        ($raw -match 'Tests failed\s*:\s*0\b') -and
        ($raw -match 'Tests skipped\s*:\s*0\b') -and
        ([string]$record.exit_code -eq '0')
    $isFail = ($raw -match '(?m)\bFAIL\s+FPM:') -and
        ($raw -match 'Tests failed\s*:\s*[1-9]') -and
        ([string]$record.exit_code -ne '0')
    if ($isPass) { $record.outcome = 'passed' }
    elseif ($isFail) { $record.outcome = 'failed' }
    else { $record.outcome = 'inconclusive' }
    Write-Host "PHP $($record.version): $($record.outcome) (saved log; exit=$($record.exit_code))"
}
$affected = @($records | Where-Object version -eq '8.3.36')
$fixed = @($records | Where-Object version -eq '8.3.37')
if ($affected.Count -ne 1 -or $fixed.Count -ne 1) { throw 'Expected 8.3.36 and 8.3.37 records' }
$verdict = if ($affected[0].outcome -eq 'failed' -and $fixed[0].outcome -eq 'passed') {
    'regression_differential_observed'
} else { 'inconclusive' }
# Retain all source evidence and avoid altering the original summary unexpectedly.
$output = Join-Path $evidence 'nonasan-results-reclassified.json'
[pscustomobject]@{
    classification = $verdict
    native_memory_effect = 'not_established'
    remote_exploitability = 'not_established'
    test = 'sapi/fpm/tests/ghsa-g3vh-838c-65v7.phpt'
    source = 'existing saved logs; no test rerun'
    results = $records
} | ConvertTo-Json -Depth 8 | Set-Content -Encoding utf8 $output
Write-Host "Evidence: $output"
