param(
    [string]$ProjectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$here = $PSScriptRoot
$affected = Join-Path $here 'evidence\r2-tracked-abort-8.3.36'
$fixed = Join-Path $here 'evidence\r2-tracked-fixed-control-8.3.37'
$outDir = Join-Path $ProjectRoot 'release\p389-r2-native-uaf'
function Require-File([string]$path) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Missing source evidence: $path" }
    return $path
}
function Hash-Artifact([string]$path) {
    $f = Get-Item -LiteralPath (Require-File $path)
    return [ordered]@{path = $f.FullName; bytes = $f.Length; sha256 = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash.ToLowerInvariant()}
}
$affectedJsonPath = Require-File (Join-Path $affected 'r2-abort-result.json')
$fixedJsonPath = Require-File (Join-Path $fixed 'fixed-control-result.json')
$asanPath = Require-File (Join-Path $affected 'artifacts\sessions\asan.17')
$affectedOutPath = Require-File (Join-Path $affected 'artifacts\fpm-output.txt')
$fixedReqPath = Require-File (Join-Path $fixed 'artifacts\requests.txt')
$fixedOutPath = Require-File (Join-Path $fixed 'artifacts\fpm-output.txt')
$a = Get-Content -LiteralPath $affectedJsonPath -Raw | ConvertFrom-Json
$f = Get-Content -LiteralPath $fixedJsonPath -Raw | ConvertFrom-Json
$asan = Get-Content -LiteralPath $asanPath -Raw
$affectedFpm = Get-Content -LiteralPath $affectedOutPath -Raw
$fixedRequests = Get-Content -LiteralPath $fixedReqPath -Raw
$fixedFpm = Get-Content -LiteralPath $fixedOutPath -Raw
# Require both the error and the allocation/free/access chains; do not accept only an ASan keyword.
$uafHeader = $asan -match '(?m)ERROR: AddressSanitizer: heap-use-after-free'
$access = $asan -match '(?s)READ of size [1-9]\d*.*?zend_string_release.*?php_session_cleanup_filename.*?php_rshutdown_session_globals'
$free = $asan -match '(?s)freed by thread T\d+ here:.*?tracked_free_all.*?zend_mm_shutdown.*?shutdown_memory_manager.*?php_request_shutdown'
$allocate = $asan -match '(?s)previously allocated by thread T\d+ here:.*?tracked_malloc.*?zend_string_(?:falloc|alloc|init)'
$summary = $asan -match 'SUMMARY: AddressSanitizer: heap-use-after-free.*zend_string_release'
$affectedMode = ($a.allocator_mode -eq 'system_allocator_tracked_allocations') -and ($a.worker_tracked_allocator_verified -eq $true) -and ($a.worker_identity_env_verified -eq $true) -and ($a.worker_consumer_env_verified -eq $true)
$affectedPoisoned = ((Get-Content -LiteralPath (Require-File (Join-Path $affected 'artifacts\sessions\native-state.log')) -Raw) -match 'R2_NATIVE_RINIT phase=before pid=(\d+) retained=1 poisoned=1')
$beforeRelease = ((Get-Content -LiteralPath (Require-File (Join-Path $affected 'artifacts\sessions\native-lifetime.log')) -Raw) -match 'R2_NATIVE_LIFETIME event=before_release pid=\d+ retained=1 poisoned=1')
$affectedAbort = $affectedFpm -match 'child 17 exited on signal 6 \(SIGABRT\)'
$fixedMode = ($f.fixed_version -eq '8.3.37') -and ($f.allocator_mode -eq 'USE_ZEND_ALLOC=0 USE_TRACKED_ALLOC=1') -and ($f.worker_env_verified -eq $true)
$fixedWorker = ($f.producer_worker -eq $f.identity_worker) -and ($f.producer_worker -ne $f.consumer_worker) -and ($f.fixed_worker_replaced -eq $true)
$fixedCompleted = ($f.pass -eq $true) -and ($f.all_requests_completed -eq $true) -and ($f.producer_shutdown_trigger_verified -eq $true) -and ($f.consumer_no_session_api_verified -eq $true) -and ($f.asan_report_count -eq 0) -and ($f.worker_sigabrt_observed -eq $false) -and ($f.exit_code -eq '0')
$fixedRequestEvidence = ($fixedRequests -match '(?m)^IDENTITY \{"ok":true') -and ($fixedRequests -match '(?m)^PRODUCER \{"ok":true') -and ($fixedRequests -match '(?m)^CONSUMER \{"ok":true')
$fixedNoAbort = $fixedFpm -notmatch 'exited on signal 6 \(SIGABRT\)'
$checks = [ordered]@{
    affected_asan_uaf_header = [bool]$uafHeader
    affected_session_invalid_read_stack = [bool]$access
    affected_request_teardown_free_stack = [bool]$free
    affected_filename_allocation_stack = [bool]$allocate
    affected_asan_uaf_summary = [bool]$summary
    affected_tracked_allocator_verified = [bool]$affectedMode
    affected_retained_poisoned_at_consumer = [bool]$affectedPoisoned
    affected_release_entry_with_poisoned_pointer = [bool]$beforeRelease
    affected_worker_sigabrt = [bool]$affectedAbort
    fixed_php_version_and_allocator_verified = [bool]$fixedMode
    fixed_worker_replaced = [bool]$fixedWorker
    fixed_control_completed_without_asan_error = [bool]$fixedCompleted
    fixed_all_requests_in_raw_evidence = [bool]$fixedRequestEvidence
    fixed_no_worker_sigabrt = [bool]$fixedNoAbort
}
$failed = @($checks.Keys | Where-Object { -not $checks[$_] })
$pass = $failed.Count -eq 0
$artifacts = @(
    Hash-Artifact $affectedJsonPath
    Hash-Artifact $asanPath
    Hash-Artifact $affectedOutPath
    Hash-Artifact (Join-Path $affected 'artifacts\sessions\native-state.log')
    Hash-Artifact (Join-Path $affected 'artifacts\sessions\native-lifetime.log')
    Hash-Artifact $fixedJsonPath
    Hash-Artifact $fixedReqPath
    Hash-Artifact $fixedOutPath
)
$decision = if ($pass) { 'diagnostic_native_uaf_affected_fixed_comparison_passed' } else { 'not_accepted_evidence_checks_failed' }
$record = [ordered]@{
    schema = 'vulnora.p389.r2.diagnostic-acceptance.v1'
    requirement = 'R2'
    decision = $decision
    diagnostic_criterion_pass = $pass
    affected_php = '8.3.36'
    fixed_php = '8.3.37'
    allocator_configuration = 'USE_ZEND_ALLOC=0 USE_TRACKED_ALLOC=1'
    observed_effect = 'ASan heap-use-after-free READ of size 4 in zend_string_release via php_session_cleanup_filename in affected PHP; fixed version replaces worker and completes consumer without ASan error'
    limitations = @('Diagnostic tracked system allocator, not production-default exploitability','Remote code execution and broader exploitation not established','R2 multipart/session/CGI subrequirements and scanner automatic finding behavior require separate acceptance','No mentor approval or 31/31 overall acceptance implied')
    checks = $checks
    failed_checks = $failed
    artifacts = $artifacts
}
New-Item -ItemType Directory -Path $outDir -Force | Out-Null
$jsonPath = Join-Path $outDir 'r2-native-uaf-acceptance.json'
$mdPath = Join-Path $outDir 'r2-native-uaf-acceptance.md'
[IO.File]::WriteAllText($jsonPath, ($record | ConvertTo-Json -Depth 12), (New-Object System.Text.UTF8Encoding($false)))
$lines = @(
    '# P389 R2 — native-UAF evidence reconciliation', '',
    "**Decision:** $decision", '',
    "**Diagnostic acceptance:** $pass", '',
    '**Affected:** PHP 8.3.36, worker PID 17, ASan heap-use-after-free read in `zend_string_release` through `php_session_cleanup_filename`, after request allocator teardown.',
    '**Fixed control:** PHP 8.3.37, worker replacement and completed consumer request, no ASan report.',
    '**Environment:** `USE_ZEND_ALLOC=0`, `USE_TRACKED_ALLOC=1`, isolated Unix-socket FastCGI.', '',
    '## Verified checks', ''
)
foreach ($k in $checks.Keys) { $lines += "- ${k}: $($checks[$k])" }
$lines += @('', '## Limitations', '', '- Diagnostic allocator condition only; production-default exploitation and RCE are **not established**.', '- Does not accept R2 multipart/session/CGI argument subrequirements or Vulnora automatic scanner classification.', '- Does not alter the 31 original requirements or represent mentor approval.', '', '## Source artifact SHA-256', '')
foreach ($item in $artifacts) { $lines += "- " + $item.sha256 + " - " + $item.path }
[IO.File]::WriteAllLines($mdPath, [string[]]$lines, (New-Object System.Text.UTF8Encoding($false)))
Write-Host "Decision: $decision"
Write-Host "Checks passed: $($checks.Count - $failed.Count)/$($checks.Count)"
if ($failed.Count -gt 0) { Write-Host 'Failed checks:'; $failed | ForEach-Object { Write-Host "  $_" } }
Write-Host "Evidence JSON: $jsonPath"
Write-Host "Evidence Markdown: $mdPath"
if (-not $pass) { exit 1 }
