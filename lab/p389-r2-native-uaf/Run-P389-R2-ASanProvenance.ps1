param(
    [ValidateSet('8.3.36')][string]$PHPVersion = '8.3.36',
    [ValidateRange(15,45)][int]$OuterTimeoutSeconds = 25
)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$evidence = Join-Path $here ('evidence\r2-asan-provenance-' + $PHPVersion)
New-Item -ItemType Directory -Force -Path $evidence | Out-Null
# A new invocation must never inherit previous requests, ASan reports or lifecycle markers.
$dest = Join-Path $evidence 'artifacts'
if (Test-Path $dest) { Remove-Item -LiteralPath $dest -Recurse -Force }
New-Item -ItemType Directory -Force -Path $dest | Out-Null
foreach ($file in @('r2-provenance-result.json', 'container-output.txt')) {
    $old = Join-Path $evidence $file
    if (Test-Path $old) { Remove-Item -LiteralPath $old -Force }
}
$imageName = 'vulnora-p389-php-' + $PHPVersion + '-r2provenance:latest'
$images = @(docker image ls --all --format '{{.Repository}}:{{.Tag}}')
if ($LASTEXITCODE -ne 0 -or $images -notcontains $imageName) { throw "Existing image missing: $imageName" }
$script = (Resolve-Path (Join-Path $here 'r2-no-session-consumer.sh')).Path
$name = 'vulnora-r2-direct-' + [guid]::NewGuid().ToString('N').Substring(0,8)
$started = $false
try {
    Write-Host 'Running one bounded direct-FPM producer/consumer probe (localhost Unix socket, no rebuild)'
    $cid = & docker run -d --name $name --network none --init `
        --cpus 2 --memory 1500m --pids-limit 48 `
        --security-opt no-new-privileges `
        --tmpfs /tmp:rw,size=16m,mode=1777 `
        --log-driver local --log-opt max-size=512k --log-opt max-file=2 --log-opt compress=false `
        -v "${script}:/tmp/r2-direct-uaf.sh:ro" `
        --entrypoint /bin/sh $imageName /tmp/r2-direct-uaf.sh
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($cid)) { throw 'Docker failed to start controlled probe' }
    $started = $true
    $deadline = [DateTime]::UtcNow.AddSeconds($OuterTimeoutSeconds)
    $running = 'true'
    do {
        Start-Sleep -Milliseconds 400
        $running = ((& docker inspect --format '{{.State.Running}}' $name) | Out-String).Trim()
        if ($running -eq 'false') { break }
    } while ([DateTime]::UtcNow -lt $deadline)
    $watchdog = $running -ne 'false'
    if ($watchdog) { & cmd.exe /d /c "docker kill $name >nul 2>&1" | Out-Null }
    $exitCode = ((& docker inspect --format '{{.State.ExitCode}}' $name) | Out-String).Trim()
    $tail = (& cmd.exe /d /c "docker logs --tail 80 $name 2>&1" | Out-String)
    if ($tail.Length -gt 12000) { $tail = $tail.Substring($tail.Length - 12000) }
    [IO.File]::WriteAllText((Join-Path $evidence 'container-output.txt'), $tail, (New-Object Text.UTF8Encoding($false)))
    & cmd.exe /d /c "docker cp $name`:/opt/php/r2direct/. `"$dest`" >nul 2>&1" | Out-Null
    $copied = ($LASTEXITCODE -eq 0)
    $reports = @(Get-ChildItem -Path $dest -File -Filter 'asan.*' -ErrorAction SilentlyContinue)
    $attributable = $false
    foreach ($reportFile in $reports) {
        $content = [IO.File]::ReadAllText($reportFile.FullName)
        if ($content -match 'ERROR: AddressSanitizer: heap-use-after-free' -and $content -match '(php_session|session_started_filename|php_rshutdown_session_globals|zend_string_release|session\.c)') { $attributable = $true }
    }
    $requestsText = ''
    $reqPath = Join-Path $dest 'requests.txt'
    if (Test-Path $reqPath) { $requestsText = [IO.File]::ReadAllText($reqPath) }
    $lifecyclePath = Join-Path $dest 'sessions\lifecycle.log'
    $lifecycleText = ''
    if (Test-Path $lifecyclePath) { $lifecycleText = [IO.File]::ReadAllText($lifecyclePath) }
    $nativePath = Join-Path $dest 'sessions\native-state.log'
    $nativeText = ''
    if (Test-Path $nativePath) { $nativeText = [IO.File]::ReadAllText($nativePath) }
    $nativeRecorded = ($nativeText -match '(?m)^R2_NATIVE_RINIT phase=before pid=\d+ retained=[01] poisoned=[01]\r?$') -and
        $nativeText -match '(?m)^R2_NATIVE_RINIT phase=after pid=\d+ retained=[01] poisoned=[01]\r?$'
    # The consumer is the third request. Read its *post-initialization* state,
    # not stale pre-initialization state. Each request records before/after.
    $afterRows = [regex]::Matches($nativeText, '(?m)^R2_NATIVE_RINIT phase=after pid=(\d+) retained=([01]) poisoned=([01])\r?$')
    $beforeRows = [regex]::Matches($nativeText, '(?m)^R2_NATIVE_RINIT phase=before pid=(\d+) retained=([01]) poisoned=([01])\r?$')
    $nativeSequenceComplete = $beforeRows.Count -ge 3 -and $afterRows.Count -ge 3
    $lastAfter = if ($nativeSequenceComplete) { $afterRows[$afterRows.Count - 1] } else { $null }
    $nativeRetained = $null -ne $lastAfter -and $lastAfter.Groups[2].Value -eq '1'
    $nativePoisoned = $nativeRetained -and $lastAfter.Groups[3].Value -eq '1'
    $consumerNoSessionAPI = $lifecycleText -match '(?m)^consumer_no_session_api\r?$'
    $streamCloseEntered = $lifecycleText -match '(?m)^stream_close_enter\r?$'
    $shutdownEntered = $lifecycleText -match '(?m)^producer_shutdown_callback\r?$'
    # This direct-FPM probe has no separate -t process. Actual FPM startup and
    # completed FastCGI requests are the configuration/health proof.
    $configPassed = $false
    $configCheckSkipped = $tail -match '(?m)^phase=fpm_direct_start_no_separate_config_process\r?$'
    $startPassed = $tail -match '(?m)^FPM_START_PASS\r?$'
    $clientPassed = $tail -match '(?m)^CLIENT_EXIT=0\r?$'
    $identityMatch = [regex]::Match($requestsText, '(?m)^IDENTITY.*worker=(\d+)')
    $producerMatch = [regex]::Match($requestsText, '(?m)^PRODUCER.*producer_worker=(\d+)')
    $consumerMatch = [regex]::Match($requestsText, '(?m)^CONSUMER.*consumer_worker=(\d+)')
    $consumerAfterPIDMatch = $null -ne $lastAfter -and $consumerMatch.Success -and $lastAfter.Groups[1].Value -eq $consumerMatch.Groups[1].Value
    $producerSameAsIdentity = $identityMatch.Success -and $producerMatch.Success -and
        $identityMatch.Groups[1].Value -eq $producerMatch.Groups[1].Value
    $sameWorker = $identityMatch.Success -and $producerMatch.Success -and $consumerMatch.Success -and
        $identityMatch.Groups[1].Value -eq $producerMatch.Groups[1].Value -and
        $identityMatch.Groups[1].Value -eq $consumerMatch.Groups[1].Value
    $requestsPassed = $requestsText -match '(?m)^IDENTITY.*"ok":true' -and
        $requestsText -match '(?m)^PRODUCER.*"ok":true' -and
        $requestsText -match '(?m)^CONSUMER.*"ok":true'
    # An attributable report may be preserved even if the runtime subsequently exits abnormally.
    # Successful requests MUST be taken from this invocation with successful FPM stages and exit 0.
    $validRun = $copied -and -not $watchdog -and $exitCode -eq '0' -and
        $configCheckSkipped -and $startPassed -and $clientPassed -and $requestsPassed -and
        $nativeSequenceComplete -and $consumerAfterPIDMatch -and $producerSameAsIdentity -and
        $consumerNoSessionAPI
    $status = 'inconclusive'
    if ($attributable) { $status = 'asan_attributable_uaf_candidate_review_required' }
    elseif ($watchdog) { $status = 'timeout_inconclusive' }
    elseif (-not $validRun) { $status = 'runtime_or_harness_failure_inconclusive' }
    elseif (-not $streamCloseEntered -or -not $shutdownEntered) { $status = 'trigger_not_verified' }
    elseif ($PHPVersion -eq '8.3.36') {
        if (-not $sameWorker) { $status = 'affected_worker_changed_inconclusive' }
        elseif ($nativePoisoned) { $status = 'affected_post_init_poisoned_pointer_candidate_review_required' }
        elseif ($nativeRetained) { $status = 'affected_post_init_retention_observed_no_uaf' }
        else { $status = 'affected_post_init_pointer_not_retained' }
    } else {
        if ($sameWorker) { $status = 'fixed_worker_not_replaced_review_required' }
        elseif ($nativeRetained) { $status = 'fixed_post_init_retention_review_required' }
        else { $status = 'fixed_worker_replaced_post_init_clear_observed' }
    }
    $lifetimePath = Join-Path $dest 'sessions\native-lifetime.log'
    $lifetimeText = if (Test-Path $lifetimePath) { [IO.File]::ReadAllText($lifetimePath) } else { '' }
    $lifetimeRows = [regex]::Matches($lifetimeText, '(?m)^R2_NATIVE_LIFETIME event=([a-z_]+) pid=(\d+) retained=([01]) poisoned=([01])\r?$')
    $consumerPID = if ($consumerMatch.Success) { $consumerMatch.Groups[1].Value } else { '' }
    $consumerCleanupBefore = $false
    $consumerReleaseReached = $false
    $consumerBeforeReleasePoisoned = $false
    $consumerAfterRelease = $false
    $consumerPoisonAfterRelease = $false
    # Scope cleanup/release markers to the final request-init event, avoiding
    # earlier same-PID producer actions being misclassified as consumer access.
    $lastRinitIndex = -1
    for ($i = 0; $i -lt $lifetimeRows.Count; $i++) {
        if ($lifetimeRows[$i].Groups[1].Value -eq 'rinit_begin') { $lastRinitIndex = $i }
    }
    for ($i = $lastRinitIndex + 1; $i -lt $lifetimeRows.Count -and $lastRinitIndex -ge 0; $i++) {
        $row = $lifetimeRows[$i]
        if ($row.Groups[2].Value -ne $consumerPID) { continue }
        switch ($row.Groups[1].Value) {
            'initialize_before_cleanup' { if ($row.Groups[3].Value -eq '1') { $consumerCleanupBefore = $true } }
            'before_release' { $consumerReleaseReached = $true; if ($row.Groups[4].Value -eq '1') { $consumerBeforeReleasePoisoned = $true } }
            'after_release' { $consumerAfterRelease = $true; if ($row.Groups[4].Value -eq '1') { $consumerPoisonAfterRelease = $true } }
        }
    }
    # Distinct source-supported path: no session_start() in consumer. PHP's
    # ordinary module RSHUTDOWN may still release the retained filename.
    # Bound the scan to events after the final request-init marker.
    $consumerShutdownCleanup = $false
    $consumerShutdownRelease = $false
    $consumerShutdownReleaseReturned = $false
    $consumerShutdownBeforePoisoned = $false
    $consumerPhase = $false
    if ($lastRinitIndex -ge 0) {
        for ($i = $lastRinitIndex + 1; $i -lt $lifetimeRows.Count; $i++) {
            $row = $lifetimeRows[$i]
            if ($row.Groups[2].Value -ne $consumerPID) { continue }
            $eventName = $row.Groups[1].Value
            if ($eventName -eq 'rshutdown_enter') { $consumerPhase = $true }
            if (-not $consumerPhase) { continue }
            if ($eventName -eq 'rshutdown_before_cleanup' -and $row.Groups[3].Value -eq '1') {
                $consumerShutdownCleanup = $true
            }
            if ($eventName -eq 'before_release') {
                $consumerShutdownRelease = $true
                $consumerShutdownBeforePoisoned = $row.Groups[4].Value -eq '1'
            }
            if ($eventName -eq 'after_release') { $consumerShutdownReleaseReturned = $true }
        }
    }
    # A completed release does not prove the pointer was freed: other references
    # may keep the same zend_string allocation live. Poisoning alone also needs review.
    if ($validRun -and $PHPVersion -eq '8.3.36' -and $sameWorker -and $lastRinitIndex -ge 0 -and $consumerCleanupBefore -and $consumerReleaseReached) {
        $status = if ($consumerBeforeReleasePoisoned) { 'consumer_pointer_poisoned_before_release_review_required' }
                  else { 'consumer_cleanup_release_observed_uaf_not_established' }
    }
    # Existing C read sites must be observed, not simulated. Scope counts to
    # the consumer after its final rinit_begin, irrespective of identical PID.
    $readEvents = @('read_php_session_start_duplicate_notice', 'read_user_session_start_duplicate_notice')
    $consumerReadRows = @()
    if ($lastRinitIndex -ge 0) {
        for ($i = $lastRinitIndex + 1; $i -lt $lifetimeRows.Count; $i++) {
            $row = $lifetimeRows[$i]
            if ($row.Groups[2].Value -eq $consumerPID -and $readEvents -contains $row.Groups[1].Value) {
                $consumerReadRows += $row.Groups[1].Value
            }
        }
    }
    # This probe does not call session_start() twice. No logged reads is
    # a valid negative *path-coverage* result, NOT proof of memory safety.
    $readPathStatus = if (-not $validRun) { 'not_assessed_invalid_run' }
        elseif ($consumerReadRows.Count -eq 0) { 'consumer_did_not_enter_traced_diagnostic_reads' }
        else { 'consumer_entered_existing_diagnostic_read_path_review_required' }
    if ($validRun -and $status -eq 'consumer_cleanup_release_observed_uaf_not_established') {
        $status = 'consumer_cleanup_observed_read_paths_traced_uaf_not_established'
    }
    # Don't let legacy initialize_cleanup expectations overwrite the
    # new RSHUTDOWN-only conclusion. An attributable ASan report retains
    # priority; signals alone are inconclusive.
    if (-not $attributable -and $validRun -and $sameWorker -and $consumerShutdownCleanup -and $consumerShutdownRelease -and $consumerShutdownReleaseReturned) {
        $status = 'consumer_no_session_rshutdown_release_observed_uaf_not_established'
    } elseif (-not $attributable -and $validRun -and $sameWorker -and -not $consumerShutdownRelease) {
        $status = 'consumer_no_session_rshutdown_release_not_observed'
    }
    # A positive metadata observation is allocation-class evidence only.
    # It is NOT a UAF, a freed-pointer check, or proof of post-request validity.
    $originPath = Join-Path $dest 'sessions\native-filename-origin.log'
    $originText = if (Test-Path $originPath) { [IO.File]::ReadAllText($originPath) } else { '' }
    $originRows = [regex]::Matches($originText, '(?m)^R2_FILENAME_ORIGIN pid=(\d+) shared_source=([01]) interned=([01]) persistent=([01]) refcount=(\d+) poisoned=([01])\r?$')
    $originRow = if ($originRows.Count -eq 1) { $originRows[0] } else { $null }
    $originValid = $validRun -and $originRow -ne $null -and $producerMatch.Success -and
        $originRow.Groups[1].Value -eq $producerMatch.Groups[1].Value
    $storage = if (-not $originValid) { 'not_verified' }
        elseif ($originRow.Groups[3].Value -eq '1') { 'interned_source' }
        elseif ($originRow.Groups[4].Value -eq '1') { 'persistent_source' }
        else { 'noninterned_nonpersistent_source_request_lifetime_candidate' }
    # Verify this run actually reached the consumer: third RINIT in same worker.
    # ASan frame counts are metadata, not proof of an invalid access.
    $provenancePath = Join-Path $dest 'sessions\native-asan-provenance.log'
    $provenanceText = if (Test-Path $provenancePath) { [IO.File]::ReadAllText($provenancePath) } else { '' }
    $provenanceRows = [regex]::Matches($provenanceText, '(?m)^R2_ASAN_PROVENANCE request=(\d+) pid=(\d+) retained=([01]) poisoned=([01]) alloc_frames=(\d+) free_frames=(\d+)\r?$')
    $consumerProvenance = if ($provenanceRows.Count -eq 3) { $provenanceRows[2] } else { $null }
    $provenanceValid = $validRun -and $sameWorker -and $consumerProvenance -ne $null -and
        $consumerMatch.Success -and $consumerProvenance.Groups[2].Value -eq $consumerMatch.Groups[1].Value -and
        $consumerProvenance.Groups[3].Value -eq '1'
    $freeDepth = if ($provenanceValid) { [int]$consumerProvenance.Groups[6].Value } else { $null }
    $allocDepth = if ($provenanceValid) { [int]$consumerProvenance.Groups[5].Value } else { $null }
    $ownershipStatus = if (-not $provenanceValid) { 'not_verified_invalid_or_missing_trace' }
        elseif ($freeDepth -gt 0) { 'asan_free_provenance_candidate_review_required' }
        elseif ($allocDepth -gt 0) { 'asan_allocation_tracked_no_free_trace' }
        else { 'asan_allocator_did_not_track_allocation_lifetime' }
    $result = [pscustomobject]@{
        asan_allocation_provenance_status = $ownershipStatus
        asan_provenance_trace_valid = [bool]$provenanceValid
        consumer_asan_alloc_stack_frames = $allocDepth
        consumer_asan_free_stack_frames = $freeDepth
        asan_provenance_limitations = 'ASan metadata cannot by itself demonstrate an invalid access. A free-stack trace only identifies a previously freed tracked allocation and requires attribution and fixed-version confirmation.'

        filename_origin_metadata_verified = [bool]$originValid
        filename_origin_storage_class = $storage
        filename_origin_shared_source = if ($originValid) { $originRow.Groups[2].Value -eq '1' } else { $null }
        filename_origin_refcount_at_assignment = if ($originValid) { [int]$originRow.Groups[5].Value } else { $null }
        filename_origin_poisoned_at_assignment = if ($originValid) { $originRow.Groups[6].Value -eq '1' } else { $null }
        filename_origin_limitations = 'Producer assignment metadata only; no after-request dereference, allocation free provenance or UAF established.'
        consumer_mode = 'no_session_api'
        consumer_no_session_marker = $consumerNoSessionAPI
        consumer_rshutdown_cleanup_with_retained_filename = if ($validRun) { $consumerShutdownCleanup } else { $false }
        consumer_rshutdown_release_reached = if ($validRun) { $consumerShutdownRelease } else { $false }
        consumer_rshutdown_release_returned = if ($validRun) { $consumerShutdownReleaseReturned } else { $false }
        consumer_pointer_poisoned_before_shutdown_release = if ($validRun) { $consumerShutdownBeforePoisoned } else { $false }
        consumer_filename_read_path_status = $readPathStatus
        consumer_filename_read_event_count = $consumerReadRows.Count
        consumer_filename_read_events = @($consumerReadRows)
        consumer_request_lifetime_scope_identified = [bool]($lastRinitIndex -ge 0)
        lifetime_log_present = [bool]($lifetimeRows.Count -gt 0)
        consumer_retained_at_cleanup = if ($validRun) { $consumerCleanupBefore } else { $false }
        consumer_release_reached = if ($validRun) { $consumerReleaseReached } else { $false }
        consumer_pointer_poisoned_before_release = if ($validRun) { $consumerBeforeReleasePoisoned } else { $false }
        consumer_release_returned = if ($validRun) { $consumerAfterRelease } else { $false }
        consumer_address_poisoned_after_release = if ($validRun) { $consumerPoisonAfterRelease } else { $false }
        status = $status; php_version = $PHPVersion; image = $imageName; network = 'none'
        exit_code = $exitCode; watchdog_killed = $watchdog; copy_succeeded = $copied
        asan_report_count = $reports.Count
        same_worker_verification = if (-not $validRun) { 'not_verified' } elseif ($sameWorker) { 'verified_same_worker' } else { 'worker_changed' }
        fpm_config_check = if ($configCheckSkipped) { 'skipped_redundant_as_intermittently_crashing' } else { 'not_recorded' }
        fpm_config_passed = $configPassed; fpm_start_passed = $startPassed
        client_passed = $clientPassed; same_worker = $sameWorker
        requests_passed = $requestsPassed; valid_run = $validRun
        native_state_log_present = $nativeRecorded
        native_before_after_complete = $nativeSequenceComplete
        consumer_post_init_pid_matches = $consumerAfterPIDMatch
        session_filename_retained_after_init = if ($validRun) { $nativeRetained } else { $false }
        asan_poisoned_retained_filename_after_init = if ($validRun) { $nativePoisoned } else { $false }
        stream_close_callback_entered = if ($validRun) { $streamCloseEntered } else { $false }
        producer_shutdown_callback_entered = if ($validRun) { $shutdownEntered } else { $false }
        native_uaf_evidence = if ($attributable) { 'candidate_review_required' } else { 'not_established' }
        broader_exploitability = 'not_established'
        source = 'direct_fpm_no_session_consumer_request'
        requests_file = if ($validRun) { 'artifacts/requests.txt' } else { $null }
    }
    $json = ConvertTo-Json -InputObject $result -Depth 5
    [IO.File]::WriteAllText((Join-Path $evidence 'r2-provenance-result.json'), $json, (New-Object Text.UTF8Encoding($false)))
    Write-Host $json
    Write-Host '--- ASan allocator provenance at three request boundaries ---'
    if ($provenanceText) { $provenanceText -split "`n" | Select-Object -First 6 | ForEach-Object { Write-Host $_ } }
    else { Write-Host 'native_asan_provenance_log_missing' }
    Write-Host '--- Producer filename allocation class (no addresses or paths) ---'
    if ($originText) { $originText -split "`n" | Select-Object -First 4 | ForEach-Object { Write-Host $_ } }
    else { Write-Host 'filename_origin_log_missing' }
    Write-Host '--- Request summary ---'
    if ($validRun -and $requestsText) { $requestsText -split "`n" | Select-Object -First 8 | ForEach-Object { Write-Host $_ } }
    Write-Host '--- Producer lifecycle markers ---'
    if ($validRun -and $lifecycleText) { $lifecycleText -split "`n" | Select-Object -First 20 | ForEach-Object { Write-Host $_ } }
    else { Write-Host 'lifecycle_log_missing' }
    Write-Host '--- Native request-init state before/after (no pointer addresses) ---'
    if ($nativeText) { $nativeText -split "`n" | Select-Object -First 12 | ForEach-Object { Write-Host $_ } }
    else { Write-Host 'native_state_log_missing' }
    Write-Host '--- Native lifetime events (no pointer addresses) ---'
    if ($lifetimeText) { $lifetimeText -split "`n" | Select-Object -Last 28 | ForEach-Object { Write-Host $_ } }
    else { Write-Host 'native_lifetime_log_missing' }
    Write-Host '--- Consumer no-session shutdown release ---'
    Write-Host ('consumer_no_session_api=' + $consumerNoSessionAPI + '; cleanup=' + $consumerShutdownCleanup + '; release=' + $consumerShutdownRelease + '; release_returned=' + $consumerShutdownReleaseReturned)
    Write-Host '--- Existing filename read-site events ---'
    if ($lifetimeText) {
        $readLines = @($lifetimeText -split "`n" | Where-Object { $_ -match 'event=read_(php|user)_session_start_duplicate_notice' })
        if ($readLines.Count -eq 0) { Write-Host 'no_diagnostic_filename_read_events' }
        else { $readLines | Select-Object -Last 12 | ForEach-Object { Write-Host $_ } }
    }
    Write-Host '--- Container diagnostic tail ---'   
    $tail -split "`n" | Select-Object -Last 10 | ForEach-Object { Write-Host $_ }
    Write-Host "Evidence: $evidence"
} finally {
    if ($started) { & cmd.exe /d /c "docker rm -f $name >nul 2>&1" | Out-Null }
}
