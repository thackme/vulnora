# P350: Auth decision regressions + authenticated, bounded automatic POST integration
# Runs only against explicitly enumerated P290 lab deployments; no source changes other than the new Go test file.
$ErrorActionPreference = 'Stop'
$repo = (Get-Location).Path
if (-not (Test-Path (Join-Path $repo 'internal\scanner\scanner.go'))) {
    throw 'Run this script from the Vulnora repository root.'
}
$out = Join-Path $repo 'release\p350-consolidated'
New-Item -ItemType Directory -Force -Path $out | Out-Null
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$testPath = Join-Path $repo 'internal\scanner\p350_session_status_test.go'

Write-Host "`n=== P350-A: Authentication decision regressions ==="
if (Test-Path -LiteralPath $testPath) {
    Write-Host 'P350 regression test file already exists; retaining existing file.'
} else {
$goTest = @'
package scanner

import (
    "context"
    "net/http"
    "net/http/httptest"
    "testing"
)

func TestP350SessionVerificationStatuses(t *testing.T) {
    tests := []struct {
        name          string
        anonymousCode int
        anonymousBody string
        validCookie   bool
        wantVerified  bool
    }{
        {name: "anonymous_401_is_valid_denial", anonymousCode: http.StatusUnauthorized, wantVerified: true, validCookie: true},
        {name: "anonymous_403_is_valid_denial", anonymousCode: http.StatusForbidden, wantVerified: true, validCookie: true},
        {name: "anonymous_200_without_marker", anonymousCode: http.StatusOK, anonymousBody: "PUBLIC_LOGIN", wantVerified: true, validCookie: true},
        {name: "anonymous_200_leaks_marker", anonymousCode: http.StatusOK, anonymousBody: "P350_PRIVATE_MARKER", wantVerified: false, validCookie: true},
        {name: "anonymous_500_fails_closed", anonymousCode: http.StatusInternalServerError, wantVerified: false, validCookie: true},
        {name: "invalid_cookie_fails_closed", anonymousCode: http.StatusUnauthorized, wantVerified: false, validCookie: false},
    }
    for _, tc := range tests {
        t.Run(tc.name, func(t *testing.T) {
            srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
                if r.URL.Path == "/app/protected" {
                    if r.Header.Get("Cookie") == "p350=valid" {
                        w.WriteHeader(http.StatusOK)
                        _, _ = w.Write([]byte("P350_PRIVATE_MARKER"))
                        return
                    }
                    w.WriteHeader(tc.anonymousCode)
                    _, _ = w.Write([]byte(tc.anonymousBody))
                    return
                }
                w.WriteHeader(http.StatusOK)
                _, _ = w.Write([]byte("<html><body>Public lab index</body></html>"))
            }))
            defer srv.Close()
            cookie := "p350=invalid"
            if tc.validCookie {
                cookie = "p350=valid"
            }
            rep, err := Run(context.Background(), Config{
                Target: srv.URL + "/app/", Scope: "path",
                Cookie: cookie,
                SessionVerifyURL: srv.URL + "/app/protected",
                SessionVerifyMarker: "P350_PRIVATE_MARKER",
                RulesDir: t.TempDir(), WorkflowsDir: t.TempDir(),
                MaxPages: 1, MaxRequests: 20, DisableAutoProbes: true,
            })
            if err != nil {
                t.Fatalf("scan failed: %v", err)
            }
            if tc.wantVerified {
                if rep.AuthStatus != "authenticated_verified_with_cookie" || rep.Status != "completed" {
                    t.Fatalf("expected verified session: status=%s auth=%s diagnostics=%+v", rep.Status, rep.AuthStatus, rep.SessionVerification)
                }
            } else {
                if rep.AuthStatus != "session-verification-failed" || rep.Status != "partial" || rep.Stats.PagesCrawled != 0 {
                    t.Fatalf("expected fail closed: status=%s auth=%s pages=%d diagnostics=%+v", rep.Status, rep.AuthStatus, rep.Stats.PagesCrawled, rep.SessionVerification)
                }
            }
        })
    }
}
'@
    [IO.File]::WriteAllText($testPath, $goTest, $utf8NoBom)
}
& gofmt -w $testPath
if ($LASTEXITCODE -ne 0) { throw 'gofmt failed' }
& go test ./internal/scanner -run '^TestP350SessionVerificationStatuses$' -count=1 -v 2>&1 |
    Tee-Object -FilePath (Join-Path $out 'auth-regression-results.txt')
if ($LASTEXITCODE -ne 0) { throw 'P350 authentication regressions failed. Stop before live testing.' }
Write-Host "`n=== P350-B: Full repository regression suite ==="
& go test ./... -count=1 2>&1 | Tee-Object -FilePath (Join-Path $out 'repository-tests.txt')
if ($LASTEXITCODE -ne 0) { throw 'Repository regressions failed. Stop before live testing.' }

# These URLs are deliberately hardcoded to the user's four existing, authorized P290 fixture deployments.
# Observable FPM is already validated by P349. This batch covers the remaining three.
$deployments = @(
    [pscustomobject]@{ Name = 'windows-xampp'; Base = 'http://192.168.28.130/p290/' },
    [pscustomobject]@{ Name = 'fpm-restricted'; Base = 'http://127.0.0.1:18290/p290/' },
    [pscustomobject]@{ Name = 'php-cgi'; Base = 'http://127.0.0.1:18292/p290/' }
)
$results = New-Object System.Collections.Generic.List[object]
Write-Host "`n=== P350-C: Three remaining real PHP deployments ==="
foreach ($d in $deployments) {
    Write-Host "`n--- $($d.Name) : $($d.Base) ---"
    $base = $d.Base
    $login = "${base}login.php"
    $verify = "${base}protected.php"
    $action = "${base}echo.php"
    $marker = 'P290_AUTHENTICATED_RESOURCE'
    $dir = Join-Path $out $d.Name
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $result = [ordered]@{ Deployment = $d.Name; Base = $base; Status = 'not_run'; Auth = ''; Pages = $null; SQLControlPosts = $null; ActiveRequests = $null; TotalRequests = $null; Errors = $null; SQLAssessment = ''; Reason = '' }
    # Fail/skip a deployment independently; never silently mark its acceptance passed.
    try {
        $health = Invoke-WebRequest -Uri $login -Method GET -UseBasicParsing -TimeoutSec 8
        if ($health.StatusCode -ne 200) { throw 'Login endpoint did not return HTTP 200' }
        $secure = Read-Host "Enter P290 fixture password for $($d.Name)" -AsSecureString
        $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
        try {
            $password = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
            $loginResponse = Invoke-WebRequest -Uri $login -Method POST `
                -Body @{ password = $password } -ContentType 'application/x-www-form-urlencoded' `
                -SessionVariable webSession -UseBasicParsing -TimeoutSec 10
        } finally {
            [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
            Remove-Variable password,secure -ErrorAction SilentlyContinue
        }
        if ($loginResponse.StatusCode -ne 200 -or $loginResponse.Content -notmatch 'P290_LOGIN_OK') {
            throw 'Login marker not confirmed'
        }
        $protected = Invoke-WebRequest -Uri $verify -WebSession $webSession -UseBasicParsing -TimeoutSec 10
        if ($protected.StatusCode -ne 200 -or -not $protected.Content.Contains($marker)) {
            throw 'Protected resource failed with authenticated session'
        }
        $cookies = @($webSession.Cookies.GetCookies($base))
        if ($cookies.Count -eq 0) { throw 'No session cookie' }
        $env:VULNORA_SESSION_COOKIE = ($cookies | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join '; '
        $form = @{ forms = @( @{ action = $action; method = 'POST'; post_read_only = $true;
            test_parameter = 'message'; baseline_value = 'vulnora'; baseline_contains = 'P290_POST_OK';
            sql_control_style = 'string'; fields = @{ message = @{ literal = 'vulnora' } } } ) }
        $configPath = Join-Path $dir 'approved-post-form.json'
        $reportPath = Join-Path $dir 'scan.json'
        [IO.File]::WriteAllText($configPath, ($form | ConvertTo-Json -Depth 10), $utf8NoBom)
        & go run ./cmd/vulnora scan -u $base -workflows workflows -scope path `
            -session-cookie-env VULNORA_SESSION_COOKIE `
            -session-verify-url $verify -session-verify-marker $marker `
            -sql-form-values $configPath -active -authorize-lab -auto-probes=false `
            -max-pages 7 -max-requests 20 -timeout 10s -output $reportPath
        if ($LASTEXITCODE -ne 0) { throw 'Vulnora process exited nonzero' }
        if (-not (Test-Path $reportPath)) { throw 'No scan report generated' }
        $r = Get-Content $reportPath -Raw | ConvertFrom-Json
        $assessments = @($r.parameter_assessments | Where-Object {
            $_.workflow -eq 'generic-sql-post' -and $_.parameter -eq 'message'
        })
        $result.Status = if ($r.status -eq 'completed' -and
            $r.auth_status -eq 'authenticated_verified_with_cookie' -and
            $r.stats.sql_control_posts -eq 6 -and
            $r.stats.active_requests -le 20 -and
            $r.stats.errors -eq 0 -and
            $assessments.Count -eq 1 -and $assessments[0].outcome -eq 'not_observed') { 'passed_scoped' } else { 'review_required' }
        $result.Auth = $r.auth_status
        $result.Pages = $r.stats.pages_crawled
        $result.SQLControlPosts = $r.stats.sql_control_posts
        $result.ActiveRequests = $r.stats.active_requests
        $result.TotalRequests = $r.stats.requests_total
        $result.Errors = $r.stats.errors
        $result.SQLAssessment = ($assessments | Select-Object -First 1 -ExpandProperty outcome)
        if ($result.Status -ne 'passed_scoped') { $result.Reason = 'One or more integration acceptance checks did not pass; review scan.json' }
    } catch {
        $result.Status = 'blocked'
        $result.Reason = $_.Exception.Message
        Write-Warning "$($d.Name): $($result.Reason)"
    } finally {
        Remove-Item Env:VULNORA_SESSION_COOKIE -ErrorAction SilentlyContinue
        Remove-Variable webSession -ErrorAction SilentlyContinue
    }
    $results.Add([pscustomobject]$result)
}
$results | Export-Csv -NoTypeInformation -Encoding UTF8 (Join-Path $out 'deployment-summary.csv')
[IO.File]::WriteAllText((Join-Path $out 'deployment-summary.json'), ($results | ConvertTo-Json -Depth 6), $utf8NoBom)
Write-Host "`n=== P350 CONSOLIDATED SUMMARY ==="
$results | Format-Table Deployment,Status,Auth,SQLControlPosts,ActiveRequests,Errors,SQLAssessment -AutoSize
Write-Host "Evidence: $out"
Write-Host 'P349 covers observable FPM separately. P350 scoped passes do not complete all R1-R9 or 31/31 requirements.'
if (@($results | Where-Object { $_.Status -ne 'passed_scoped' }).Count -gt 0) {
    Write-Warning 'One or more deployment integrations remain blocked or require review.'
}
