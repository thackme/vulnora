param([ValidateRange(15,40)][int]$OuterTimeoutSeconds = 30)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$evidence = Join-Path $here 'evidence\asan-preflight'
New-Item -ItemType Directory -Force -Path $evidence | Out-Null
$imageName = 'vulnora-p389-php-8.3.36-asan:latest'
$names = @(docker image ls --all --format '{{.Repository}}:{{.Tag}}')
if ($LASTEXITCODE -ne 0 -or $names -notcontains $imageName) { throw "Missing existing ASan image: $imageName" }
$script = (Resolve-Path (Join-Path $here 'asan-preflight.sh')).Path
$fixture = (Resolve-Path (Join-Path $here 'vulnora-r2-asan-smoke.phpt')).Path
$name = 'vulnora-r2-preflight-' + [guid]::NewGuid().ToString('N').Substring(0,8)
$started = $false
try {
    Write-Host 'Running bounded ASan preflight (no UAF trigger or build)'
    $container = & docker run -d --name $name --network none --init `
        --cpus 2 --memory 1500m --pids-limit 48 `
        --security-opt no-new-privileges `
        --tmpfs /tmp:rw,size=16m,mode=1777 `
        --log-driver local --log-opt max-size=1m --log-opt max-file=2 --log-opt compress=false `
        -v "${script}:/tmp/r2-preflight.sh:ro" `
        -v "${fixture}:/opt/php/sapi/fpm/tests/vulnora-r2-asan-smoke.phpt:ro" `
        --entrypoint /bin/sh $imageName /tmp/r2-preflight.sh
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($container)) { throw 'Docker container failed to start' }
    $started = $true
    $deadline = [DateTime]::UtcNow.AddSeconds($OuterTimeoutSeconds)
    $running = 'true'
    do {
        Start-Sleep -Milliseconds 500
        $running = ((& docker inspect --format '{{.State.Running}}' $name) | Out-String).Trim()
        if ($running -eq 'false') { break }
    } while ([DateTime]::UtcNow -lt $deadline)
    $watchdog = ($running -ne 'false')
    if ($watchdog) { & cmd.exe /d /c "docker kill $name >nul 2>&1" | Out-Null }
    $exitCode = ((& docker inspect --format '{{.State.ExitCode}}' $name) | Out-String).Trim()
    # Native stderr becomes an ErrorRecord under PowerShell 5.1 EAP=Stop.
    # Capture via cmd, but avoid unbounded output by using docker --tail.
    $tail = (& cmd.exe /d /c "docker logs --tail 80 $name 2>&1" | Out-String)
    if ($tail.Length -gt 12000) { $tail = $tail.Substring($tail.Length - 12000) }
    [IO.File]::WriteAllText((Join-Path $evidence 'stdout-tail.txt'), $tail, (New-Object Text.UTF8Encoding($false)))
    # FPM output lives in the persistent /opt/php/r2asan directory and
    # is collected with the sanitizer directory below (not via /tmp).
    $dest = Join-Path $evidence 'sanitizer'
    New-Item -ItemType Directory -Force -Path $dest | Out-Null
    # Copy reports from the stopped container BEFORE removing it.
    & cmd.exe /d /c "docker cp $name`:/opt/php/r2asan/. `"$dest`" >nul 2>&1" | Out-Null
    $copied = ($LASTEXITCODE -eq 0)
    $fpmOutput = Join-Path $evidence 'fpm-smoke-output.txt'
    $copiedFpm = Join-Path $dest 'fpm-smoke-output.txt'
    $fpmOutputCopied = $copied -and (Test-Path -LiteralPath $copiedFpm)
    if ($fpmOutputCopied) { Copy-Item -LiteralPath $copiedFpm -Destination $fpmOutput -Force }
    $files = @(Get-ChildItem -Path $dest -File -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match '^(canary|php|fpm)\.[0-9]+$' })
    $cli = ($tail -match 'PHP_CLI_PASS')
    $canary = ($tail -match 'ASAN_CANARY_PASS')
    $fpm = ($tail -match 'FPM_SMOKE_PASS')
    $status = if ($watchdog) { 'timeout' } elseif ($cli -and $canary -and $fpm -and [int]$exitCode -eq 0 -and $copied) { 'prerequisites_passed' } else { 'blocked' }
    $result = [pscustomobject]@{
        status = $status; cli_ok = $cli; sanitizer_canary_ok = $canary; fpm_smoke_ok = $fpm
        container_exit_code = $exitCode; watchdog_killed = $watchdog
        sanitizer_copy_succeeded = $copied; sanitizer_file_count = $files.Count
        fpm_output_copied = $fpmOutputCopied; fpm_output_file = if ($fpmOutputCopied) { 'fpm-smoke-output.txt' } else { $null }
        scope = 'preflight_only_no_cve_trigger'; native_uaf_evidence = 'not_assessed'
    }
    $json = ConvertTo-Json -InputObject $result -Depth 5
    [IO.File]::WriteAllText((Join-Path $evidence 'preflight-result.json'), $json, (New-Object Text.UTF8Encoding($false)))
    Write-Host $json
    Write-Host '--- Last diagnostic lines ---'
    $tail -split "`n" | Select-Object -Last 16 | ForEach-Object { Write-Host $_ }
    Write-Host "Saved evidence: $evidence"
} finally {
    if ($started) { & cmd.exe /d /c "docker rm -f $name >nul 2>&1" | Out-Null }
}
