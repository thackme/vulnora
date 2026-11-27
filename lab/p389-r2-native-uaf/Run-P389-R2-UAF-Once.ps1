param([ValidateRange(8,45)][int]$TimeoutSeconds = 20)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = (Resolve-Path $here).Path
$evidence = Join-Path $root 'evidence'
New-Item -ItemType Directory -Force -Path $evidence | Out-Null
$imageName = 'vulnora-p389-php-8.3.36-asan:latest'
# Avoid Docker's --quiet output piped through Select-Object -First 1 in
# Windows PowerShell 5.1: the early-closing pipeline can yield a false negative.
# Enumerate the small local image-name list and match the exact name/tag.
$imageNames = @(docker image ls --all --format '{{.Repository}}:{{.Tag}}')
if ($LASTEXITCODE -ne 0) { throw 'Docker image listing failed.' }
if (-not ($imageNames -contains $imageName)) {
    throw "Existing ASan image '$imageName' not found; no build is attempted."
}
Write-Host "Verified existing image: $imageName"
$testFile = (Resolve-Path (Join-Path $root 'vulnora-r2-uaf-controlled.phpt')).Path
$testContainer = '/opt/php/sapi/fpm/tests/vulnora-r2-uaf-controlled.phpt'
$name = 'vulnora-p389-uaf-' + [Guid]::NewGuid().ToString('N').Substring(0,8)
$started = $false
$exitCode = $null
$timedOut = $false
$raw = ''
try {
    Write-Host "Running one isolated ASan test on PHP 8.3.36; maximum ${TimeoutSeconds}s; no image rebuild"
    # Detached execution avoids unbounded PowerShell stdout; the daemon log is size-limited.
    $containerId = docker run -d --name $name --network none --init `
      --cpus 2 --memory 1500m --pids-limit 48 `
      --security-opt no-new-privileges `
      --tmpfs /tmp:rw,size=16m,mode=1777 `
      --log-driver local --log-opt max-size=1m --log-opt max-file=2 --log-opt compress=false `
      -e 'TEST_FPM_RUN_AS_ROOT=1' `
      -e 'ASAN_OPTIONS=detect_leaks=0:abort_on_error=1:halt_on_error=1:log_path=/tmp/r2asan/asan' `
      -v "${testFile}:${testContainer}:ro" `
      --entrypoint /bin/bash $imageName `
      -lc "mkdir -p /tmp/r2asan; exec timeout -s TERM -k 2s ${TimeoutSeconds}s /opt/php/sapi/cli/php /opt/php/run-tests.php -q $testContainer"
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($containerId)) {
        throw 'Docker did not create the ASan test container.'
    }
    $started = $true
    $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds + 6)
    do {
        Start-Sleep -Milliseconds 400
        $running = (docker inspect --format '{{.State.Running}}' $name | Out-String).Trim()
        if ($running -eq 'false') { break }
    } while ([DateTime]::UtcNow -lt $deadline)
    if ($running -ne 'false') {
        $timedOut = $true
        & cmd.exe /d /c "docker kill $name >nul 2>&1" | Out-Null
    }
    $exitCode = (docker inspect --format '{{.State.ExitCode}}' $name | Out-String).Trim()
    # Docker writes sanitizer diagnostics to stderr. Under Windows PowerShell 5.1,
    # redirected native stderr can become a terminating error when EAP=Stop.
    # cmd.exe combines the streams before PowerShell receives the output.
    # --tail and the subsequent character cap keep evidence bounded.
    $raw = (& cmd.exe /d /c "docker logs --tail 140 $name 2>&1" | Out-String)
    if ($raw.Length -gt 24000) { $raw = $raw.Substring($raw.Length - 24000) }
    [System.IO.File]::WriteAllText((Join-Path $evidence 'asan-run-tail.txt'), $raw, (New-Object System.Text.UTF8Encoding($false)))
    # /tmp is a 16-MiB tmpfs, so sanitizer reports cannot exhaust the host.
    $asanDestination = Join-Path $evidence 'asan-native-files'
    New-Item -ItemType Directory -Force -Path $asanDestination | Out-Null
    # A sanitizer that crashes early may produce no report files; treat missing
    # output as inconclusive, not as a PowerShell exception.
    $cpCmd = 'docker cp ' + $name + ':/tmp/r2asan/. ' + ' + $asanDestination +  2>nul'
    & cmd.exe /d /c $cpCmd | Out-Null
    $copySucceeded = ($LASTEXITCODE -eq 0)
    $files = @(Get-ChildItem -Path $asanDestination -File -ErrorAction SilentlyContinue)
    $native = $false
    foreach ($file in $files) {
        $data = [System.IO.File]::ReadAllText($file.FullName)
        if ($data -match 'ERROR: AddressSanitizer: heap-use-after-free' -and
            $data -match '(session_started_filename|php_rinit_session_globals|php_rshutdown_session_globals|zend_string_release|php_session)') {
            $native = $true
        }
    }
    $status = 'not_established'
    if ($native) { $status = 'asan_attributable_uaf_candidate_review_required' }
    $report = [pscustomobject]@{
        version = '8.3.36'; image = $imageName; network = 'none'; timeout_seconds = $TimeoutSeconds
        exit_code = $exitCode; watchdog_killed = $timedOut
        native_uaf_evidence = $status; broader_exploitability = 'not_established'
        sanitizer_file_count = $files.Count; sanitizer_copy_succeeded = $copySucceeded
        log = 'asan-run-tail.txt'
    }
    ConvertTo-Json -InputObject $report -Depth 6 | Set-Content -Encoding UTF8 (Join-Path $evidence 'asan-one-shot-result.json')
    Write-Host "Native ASan evidence: $status; exit=$exitCode; sanitizer files=$($files.Count)"
    Write-Host "Evidence: $evidence"
    $raw -split "`n" | Select-Object -Last 12 | ForEach-Object { Write-Host $_ }
} finally {
    if ($started) { & cmd.exe /d /c "docker rm -f $name >nul 2>&1" | Out-Null }
}
