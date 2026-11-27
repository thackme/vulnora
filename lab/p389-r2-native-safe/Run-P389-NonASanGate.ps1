param(
    [ValidateRange(10,90)][int]$TimeoutSeconds = 25,
    [switch]$BuildOnly
)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$evidence = Join-Path $here 'evidence'
New-Item -ItemType Directory -Force -Path $evidence | Out-Null
$runId = [Guid]::NewGuid().ToString('N').Substring(0,10)
$results = @()
$test = 'sapi/fpm/tests/ghsa-g3vh-838c-65v7.phpt'

foreach ($version in @('8.3.36','8.3.37')) {
    $imageName = "vulnora-p389-php-$version-nonasan"
    # Avoid PowerShell 5.1 treating a missing Docker image on stderr as a
    # terminating NativeCommandError when ErrorActionPreference is Stop.
    $localTags = @(docker image ls --format '{{.Repository}}:{{.Tag}}')
    if ($LASTEXITCODE -ne 0) { throw "Unable to list Docker images" }
    if ($localTags -notcontains "${imageName}:latest") {
        Write-Host "Preparing $imageName (official PHP binary + upstream test sources; no PHP compilation)"
        docker build -f (Join-Path $here 'Dockerfile') --build-arg "PHP_VERSION=$version" -t $imageName $here
        if ($LASTEXITCODE -ne 0) { throw "Image preparation failed for $version" }
    } else { Write-Host "Reusing $imageName" }
    if ($BuildOnly) { continue }

    $name = "vulnora-p389-gate-$runId-$($version.Replace('.',''))"
    $logPath = Join-Path $evidence "nonasan-$version.log"
    Write-Host "Running one non-ASan upstream regression, PHP $version (max ${TimeoutSeconds}s)"
    # Detached container + outer watchdog: no unbounded PowerShell pipeline or tee output.
    # Docker's own rotated local logging limits host disk use even if the test loops.
    $cmd = "exec timeout -s TERM -k 2s ${TimeoutSeconds}s /opt/php/sapi/cli/php /opt/php/run-tests.php -q -p /opt/php/sapi/cli/php $test"
    $containerStarted = $false
    try {
        $containerId = docker run -d --name $name --network none --init `
            --cpus 2 --memory 1g --pids-limit 96 `
            --cap-drop ALL --security-opt no-new-privileges `
            --log-driver local --log-opt max-size=1m --log-opt max-file=2 --log-opt compress=false `
            $imageName sh -c $cmd
        if ($LASTEXITCODE -ne 0 -or -not $containerId) { throw "Docker run failed for $version" }
        $containerStarted = $true
        $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds + 8)
        do {
            Start-Sleep -Milliseconds 400
            $running = (docker inspect --format '{{.State.Running}}' $name 2>$null | Out-String).Trim()
            if ($running -eq 'false') { break }
        } while ([DateTime]::UtcNow -lt $deadline)
        if ($running -ne 'false') {
            Write-Warning "Outer watchdog expired for $version; killing container"
            docker kill $name *> $null
        }
        $exitCode = (docker inspect --format '{{.State.ExitCode}}' $name 2>$null | Out-String).Trim()
        # Only tail stored, and it cannot grow above a 1 MB daemon cap.
        $lines = @(docker logs --tail 140 $name 2>&1 | Out-String)
        $raw = ($lines -join "`n")
        if ($raw.Length -gt 24000) { $raw = $raw.Substring($raw.Length - 24000) }
        Set-Content -Encoding utf8 -Path $logPath -Value $raw
        $status = 'inconclusive'
        if ($running -ne 'false' -or $exitCode -eq '124' -or $exitCode -eq '137') { $status = 'timeout_or_killed' }
        elseif ($raw -match '(?m)^SKIP\s' -or $raw -match 'Tests skipped\s*:\s*1\s*\(') { $status = 'skipped' }
        elseif ($raw -match '(?m)^FAIL\s' -or $raw -match 'Tests failed\s*:\s*[1-9]') { $status = 'failed' }
        elseif ($exitCode -eq '0' -and $raw -match '(?m)\bPASS\s+FPM:' -and $raw -match 'Tests failed\s*:\s*0\b' -and $raw -match 'Tests skipped\s*:\s*0\b') { $status = 'passed' }
        elseif ($exitCode -ne '0') { $status = 'crash_or_harness_error' }
        $results += [pscustomobject]@{
            version=$version; image=$imageName; outcome=$status; exit_code=$exitCode;
            asan_instrumented=$false; network='none'; source_test_commit='e5f75febc8e5e843e298c254be11ba85d5109efe';
            log=(Split-Path -Leaf $logPath); native_memory_effect='not_established'; remote_exploitability='not_established'
        }
        Write-Host "PHP $version`: $status (exit=$exitCode); saved $logPath"
        $raw -split "`n" | Select-Object -Last 18 | ForEach-Object { Write-Host $_ }
    }
    finally {
        if ($containerStarted) { docker rm -f $name *> $null }
    }
}
if (-not $BuildOnly) {
    $summary = Join-Path $evidence 'nonasan-results.json'
    $results | ConvertTo-Json -Depth 4 | Set-Content -Encoding utf8 $summary
    Write-Host "Evidence: $summary"
    Write-Host 'A passing regression demonstrates expected worker lifecycle, NOT memory exploitation.'
}
