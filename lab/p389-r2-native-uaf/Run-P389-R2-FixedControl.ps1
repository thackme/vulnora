param([ValidateRange(15,45)][int]$OuterTimeoutSeconds = 25)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$evidence = Join-Path $here 'evidence\r2-tracked-fixed-control-8.3.37'
$dest = Join-Path $evidence 'artifacts'
New-Item -ItemType Directory -Force -Path $evidence | Out-Null
if (Test-Path $dest) { Remove-Item -LiteralPath $dest -Recurse -Force }
New-Item -ItemType Directory -Force -Path $dest | Out-Null
foreach ($f in @('fixed-control-result.json','container-output.txt')) {
    $p = Join-Path $evidence $f
    if (Test-Path $p) { Remove-Item -LiteralPath $p -Force }
}
$imageName = 'vulnora-p389-php-8.3.37-asan:latest'
$images = @(docker image ls --all --format '{{.Repository}}:{{.Tag}}')
if ($LASTEXITCODE -ne 0 -or $images -notcontains $imageName) { throw "Missing fixed ASan image: $imageName (do not substitute PHP 8.3.36)" }
$script = (Resolve-Path (Join-Path $here 'r2-tracked-fixed-control.sh')).Path
$name = 'vulnora-r2-fixed-' + [guid]::NewGuid().ToString('N').Substring(0,8)
$started = $false
try {
    Write-Host 'PHP 8.3.37 fixed control: identical tracked allocator, three local FastCGI requests, no rebuild'
    $cid = & docker run -d --name $name --network none --init `
        --cpus 2 --memory 1500m --pids-limit 48 `
        --security-opt no-new-privileges `
        -e USE_ZEND_ALLOC=0 -e USE_TRACKED_ALLOC=1 `
        --tmpfs /tmp:rw,size=16m,mode=1777 `
        --log-driver local --log-opt max-size=512k --log-opt max-file=2 --log-opt compress=false `
        -v "${script}:/tmp/r2-direct-uaf.sh:ro" `
        --entrypoint /bin/sh $imageName /tmp/r2-direct-uaf.sh
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($cid)) { throw 'Docker control failed to start' }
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
    [IO.File]::WriteAllText((Join-Path $evidence 'container-output.txt'),$tail,(New-Object Text.UTF8Encoding($false)))
    & cmd.exe /d /c "docker cp $name`:/opt/php/r2direct/. `"$dest`" >nul 2>&1" | Out-Null
    $copied = ($LASTEXITCODE -eq 0)
    $requests = ''
    $requestPath = Join-Path $dest 'requests.txt'
    if (Test-Path $requestPath) { $requests = [IO.File]::ReadAllText($requestPath) }
    $lifecycle = ''
    $lifePath = Join-Path $dest 'sessions\lifecycle.log'
    if (Test-Path $lifePath) { $lifecycle = [IO.File]::ReadAllText($lifePath) }
    $fpm = ''
    $fpmPath = Join-Path $dest 'fpm-output.txt'
    if (Test-Path $fpmPath) { $fpm = [IO.File]::ReadAllText($fpmPath) }
    $identity = [regex]::Match($requests, '(?m)^IDENTITY \{"ok":true,"response":"worker=(\d+)"')
    $producer = [regex]::Match($requests, '(?m)^PRODUCER \{"ok":true,"response":"producer_worker=(\d+)"')
    $consumer = [regex]::Match($requests, '(?m)^CONSUMER \{"ok":true,"response":"consumer_worker=(\d+)"')
    $workerIdentity = if ($identity.Success) { $identity.Groups[1].Value } else { $null }
    $producerPid = if ($producer.Success) { $producer.Groups[1].Value } else { $null }
    $consumerPid = if ($consumer.Success) { $consumer.Groups[1].Value } else { $null }
    $workerReplaced = $producer.Success -and $consumer.Success -and $producerPid -ne $consumerPid
    $sameProducerWorker = $identity.Success -and $producer.Success -and $workerIdentity -eq $producerPid
    $workerEnv = $lifecycle -match '(?m)^allocator_identity_zend=0 tracked=1\r?$' -and $lifecycle -match '(?m)^allocator_consumer_zend=0 tracked=1\r?$'
    $trigger = $lifecycle -match '(?m)^producer_shutdown_callback\r?$' -and $lifecycle -match '(?m)^stream_close_enter\r?$'
    $consumerNoSession = $lifecycle -match '(?m)^consumer_no_session_api\r?$'
    $asanDir = Join-Path $dest 'sessions'
    $asanFiles = @(Get-ChildItem -LiteralPath $asanDir -File -Filter 'asan.*' -ErrorAction SilentlyContinue)
    $memoryErrors = @()
    foreach ($f in $asanFiles) {
        $body = [IO.File]::ReadAllText($f.FullName)
        if ($body -match '(?i)(ERROR: AddressSanitizer|heap-use-after-free|double-free|invalid-free|SEGV on unknown address)') { $memoryErrors += $f.Name }
    }
    $allCompleted = $identity.Success -and $producer.Success -and $consumer.Success -and $tail -match '(?m)^CLIENT_EXIT=0\r?$'
    $fpmReady = $tail -match '(?m)^FPM_START_PASS\r?$'
    $sigabrt = $fpm -match 'exited on signal 6 \(SIGABRT\)'
    $pass = $copied -and -not $watchdog -and $exitCode -eq '0' -and $fpmReady -and $allCompleted -and $sameProducerWorker -and $workerReplaced -and $workerEnv -and $trigger -and $consumerNoSession -and $memoryErrors.Count -eq 0 -and -not $sigabrt
    $status = if ($pass) { 'fixed_8_3_37_control_passed_worker_replaced_no_asan_error' }
              elseif ($memoryErrors.Count -gt 0) { 'fixed_control_memory_error_review_required' }
              elseif ($watchdog) { 'fixed_control_timeout_inconclusive' }
              else { 'fixed_control_failed_or_inconclusive' }
    $result = [ordered]@{
        status=$status; fixed_version='8.3.37'; image=$imageName
        allocator_mode='USE_ZEND_ALLOC=0 USE_TRACKED_ALLOC=1'; worker_env_verified=$workerEnv
        identity_worker=$workerIdentity; producer_worker=$producerPid; consumer_worker=$consumerPid
        producer_same_as_identity=$sameProducerWorker; fixed_worker_replaced=$workerReplaced
        producer_shutdown_trigger_verified=$trigger; consumer_no_session_api_verified=$consumerNoSession
        all_requests_completed=$allCompleted; fpm_start_passed=$fpmReady
        worker_sigabrt_observed=$sigabrt; asan_report_count=$asanFiles.Count
        asan_memory_error_report_files=$memoryErrors; copied=$copied
        watchdog_killed=$watchdog; exit_code=$exitCode; pass=$pass
        caveat='Fixed-version control of a diagnostic tracked allocator configuration; does not establish production-default exploitability.'
    }
    $json = $result | ConvertTo-Json -Depth 5
    [IO.File]::WriteAllText((Join-Path $evidence 'fixed-control-result.json'),$json,(New-Object Text.UTF8Encoding($false)))
    Write-Host $json
    Write-Host '--- Requests ---'
    if ($requests) { Write-Host $requests.TrimEnd() } else { Write-Host 'requests_file_missing' }
    Write-Host '--- FPM diagnostic tail ---'
    if ($fpm) { ($fpm -split "`r?`n" | Select-Object -Last 15) | ForEach-Object { Write-Host $_ } }
    Write-Host "Evidence: $evidence"
} finally {
    if ($started) { & cmd.exe /d /c "docker rm -f $name >nul 2>&1" | Out-Null }
}
