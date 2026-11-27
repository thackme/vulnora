param([switch]$BuildOnly)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$evidence = Join-Path $here 'evidence'
New-Item -ItemType Directory -Force -Path $evidence | Out-Null
$commit = 'e5f75febc8e5e843e298c254be11ba85d5109efe'
$results = @()
foreach ($version in @('8.3.36','8.3.37')) {
    $tag = "vulnora-p389-php-$version-asan"
    # Preserve the completed 8.3.36 image. Only build versions that are absent.
    docker image inspect $tag *> $null
    if ($LASTEXITCODE -ne 0) {
        Write-Host "Building missing $tag with ASan; the Dockerfile no longer executes PHP during image build"
        docker build -f (Join-Path $here 'Dockerfile') `
          --build-arg "PHP_VERSION=$version" `
          --build-arg "UPSTREAM_COMMIT=$commit" `
          -t $tag $here
        if ($LASTEXITCODE -ne 0) { throw "Build failed for $version. No native acceptance claim." }
    } else {
        Write-Host "Reusing existing $tag; not recompiling"
    }
    if ($BuildOnly) { continue }
    Write-Host "Running one upstream regression on PHP $version (isolated network; root test opt-in)"
    $mount = "${evidence}:/evidence"
    # PHP upstream FPM harness skips root by default; opt into its explicit root-test mode.
    # Preserve test output and any sanitizer logs, and bound execution to 120 seconds.
    docker run --rm --network none --cpus 2 --memory 3g --pids-limit 256 `
      --security-opt no-new-privileges `
      -v $mount `
      -e "EXPECTED_PHP_VERSION=$version" `
      -e 'TEST_FPM_RUN_AS_ROOT=1' `
      -e 'ASAN_OPTIONS=detect_leaks=0:abort_on_error=1:log_path=/evidence/asan' `
      $tag /bin/bash -lc 'set -o pipefail; timeout 120s sapi/cli/php run-tests.php -q sapi/fpm/tests/ghsa-g3vh-838c-65v7.phpt 2>&1 | tee "/evidence/run-${EXPECTED_PHP_VERSION}.log"'
    $exit = $LASTEXITCODE
    $logFile = Join-Path $evidence "run-$version.log"
    $raw = if (Test-Path $logFile) { Get-Content $logFile -Raw } else { '' }
    $outcome = 'inconclusive'
    if ($raw -match '(?m)^SKIP\s' -or $raw -match 'Tests skipped\s*:\s*1\s*\(') { $outcome = 'skipped' }
    elseif ($raw -match '(?m)^FAIL\s' -or $raw -match 'Tests failed\s*:\s*[1-9]') { $outcome = 'failed' }
    elseif ($exit -eq 0 -and $raw -match '(?m)^PASS\s' -and $raw -match 'Tests passed\s*:\s*1\s*\(') { $outcome = 'passed' }
    $results += [pscustomobject]@{
        version=$version
        upstream_regression=$outcome
        exit_code=$exit
        asan_instrumented=$true
        native_cve_exploitability='not_established'
        upstream_commit=$commit
    }
    Write-Host "PHP $version`: $outcome (exit=$exit)"
    if ($outcome -eq 'inconclusive' -or $outcome -eq 'skipped') {
        Write-Warning "Native gate not accepted for $version. Inspect $logFile and ASan logs."
    }
}
if (-not $BuildOnly) {
    $results | ConvertTo-Json -Depth 4 | Set-Content -Encoding utf8 (Join-Path $evidence 'native-gate-results.json')
    Write-Host "Evidence: $evidence"
}
