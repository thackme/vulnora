# P359: offline reconciliation of four existing, completed PHP deployment scans.
# Creates hashed, repo-root evidence copies because v09948full restricts evidence filenames.
# This is operator-provided evidence, NOT independent acceptance or sign-off.
param([string]$Reviewer = '')
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if (-not (Test-Path '.\tools\v09948full\live.go') -or -not (Test-Path '.\go.mod')) {
    throw 'Run this script from the Vulnora repository root.'
}
if ([string]::IsNullOrWhiteSpace($Reviewer)) {
    $Reviewer = Read-Host 'Operator name for evidence provenance (NOT independent approval)'
}
if ([string]::IsNullOrWhiteSpace($Reviewer)) { throw 'Operator identification is required.' }

$out = 'release\p359-evidence-reconciliation'
New-Item -ItemType Directory -Path $out -Force | Out-Null
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
function Save-Json([string]$Path, $Object) {
    $json = ConvertTo-Json -InputObject $Object -Depth 40
    [System.IO.File]::WriteAllText([System.IO.Path]::GetFullPath($Path), $json + "`n", $utf8NoBom)
}
function Hash-File([string]$Path) { (Get-FileHash -Algorithm SHA256 -Path $Path).Hash.ToLowerInvariant() }

$inputs = @(
    @{id='windows-xampp'; runtime='apache2handler'; os='Windows'; server='Apache'; sapi='apache2handler'; path='release\p350-consolidated\windows-xampp\scan.json'; target='http://192.168.28.130/p290/'},
    @{id='fpm-restricted'; runtime='fpm-fcgi'; os='Linux'; server='nginx'; sapi='fpm-fcgi'; path='release\p350-consolidated\fpm-restricted\scan.json'; target='http://127.0.0.1:18290/p290/'},
    @{id='fpm-observable'; runtime='fpm-fcgi'; os='Linux'; server='nginx'; sapi='fpm-fcgi'; path='release\p349-fpm-post\scan.json'; target='http://127.0.0.1:18291/p290/'},
    @{id='php-cgi'; runtime='cgi-fcgi'; os='Linux'; server='lighttpd'; sapi='cgi-fcgi'; path='release\p351-cgi\scan.json'; target='http://127.0.0.1:18292/p290/'}
)

Write-Host "`n=== P359-A: Verify existing scan evidence ==="
$manifestItems = @()
$summary = @()
$allChecks = @('R1','R2','R3','R4','R5','R6','R7','R8','R9')
foreach ($d in $inputs) {
    if (-not (Test-Path -LiteralPath $d.path)) { throw "Missing original scan: $($d.path)" }
    $s = Get-Content -LiteralPath $d.path -Raw | ConvertFrom-Json
    if ($s.status -ne 'completed' -or $s.scope -ne 'path' -or $s.target -ne $d.target -or
        $s.auth_status -ne 'authenticated_verified_with_cookie' -or
        [int]$s.stats.sql_control_posts -ne 6 -or [int]$s.stats.errors -ne 0 -or
        [int]$s.stats.active_requests -gt 20 -or [int]$s.stats.active_requests -lt 6) {
        throw "P352 scoped checks not satisfied for $($d.id); no attestation generated."
    }
    $assessments = @($s.parameter_assessments | Where-Object { $_.workflow -eq 'generic-sql-post' -and $_.parameter -eq 'message' })
    if ($assessments.Count -ne 1 -or $assessments[0].outcome -ne 'not_observed') {
        throw "P352 negative POST assessment failed for $($d.id)."
    }
    $copyName = 'p359-' + $d.id + '-scan.json'
    $bundleName = 'p359-' + $d.id + '-bundle.json'
    Copy-Item -LiteralPath $d.path -Destination (Join-Path (Get-Location).Path $copyName) -Force
    $scanHash = Hash-File $copyName
    $bundle = [ordered]@{
        schema_version = 1
        deployment_id = $d.id
        environment = [ordered]@{
            os = $d.os
            web_server = $d.server
            php_version = '' # Not inferred from potentially suppressed PHP headers
            sapi = $d.sapi
        }
        evidence = @([ordered]@{
            file = $copyName
            sha256 = $scanHash
            target = $s.target
            scan_status = $s.status
        })
    }
    Save-Json $bundleName $bundle
    $bundleHash = Hash-File $bundleName
    $manifestItems += [ordered]@{
        id = $d.id
        runtime = $d.runtime
        target = $s.target
        authorized = $true # User's past authorized lab run, not permission for future probes
        executed = $true
        evidence_file = $bundleName
        evidence_sha256 = $bundleHash
        check_ids = $allChecks # Audit maps only explicit scanner evidence; no assumed R1-R9 passes
        reviewer = $Reviewer # Operator self-attestation, not independent acceptance
    }
    $summary += [pscustomobject]@{Deployment=$d.id; ScanHash=$scanHash; BundleHash=$bundleHash; POSTControls=6; Status='scoped_pass'}
    Write-Host ("Prepared {0}: scan {1}, bundle {2}" -f $d.id, $copyName, $bundleName)
}

$manifestPath = Join-Path $out 'deployment-manifest.json'
$reviewPath = Join-Path $out 'full-review-with-deployments.json'
Save-Json $manifestPath ([ordered]@{schema_version=1; deployments=$manifestItems})
Save-Json (Join-Path $out 'source-inventory.json') $summary

Write-Host "`n=== P359-B: Offline full-review with verified bundles ==="
go run ./tools/v09948full `
    -root . `
    -report 'evidence-consolidated-v09936.json' `
    -scope 'release/v1-scope.json' `
    -deployments $manifestPath `
    -output $reviewPath
if ($LASTEXITCODE -ne 0) { throw 'v09948full rejected the evidence; inspect its message. Existing scans were not modified.' }
if (-not (Test-Path $reviewPath)) { throw 'Audit output missing.' }

$r = Get-Content -LiteralPath $reviewPath -Raw | ConvertFrom-Json
$results = @($r.deployments | ForEach-Object { [pscustomobject]@{ID=$_.id; Status=$_.status; Reason=$_.reason} })
$results | Format-Table -Wrap -AutoSize
$verified = @($results | Where-Object { $_.Status -eq 'evidence_verified_requires_acceptance' }).Count
Write-Host "Verified bundles: $verified/4"
Write-Host "Historical source hashes: $($r.historical_sources_verified)"
Write-Host "Live evidence entries verified: $($r.live_evidence_verified)"
Write-Host "Overall audit decision: $($r.decision)"

$areas = @($r.areas | ForEach-Object {
    [pscustomobject]@{
        Requirement=$_.id
        HistoricalStatus=$_.historical_status
        NewLiveEvidenceCount=@($_.live_evidence).Count
        Acceptance=$_.acceptance
        Gaps=($_.gaps -join ' | ')
    }
})
$areas | Format-Table Requirement,HistoricalStatus,NewLiveEvidenceCount,Acceptance -AutoSize
$areas | Export-Csv (Join-Path $out 'r1-r9-pending.csv') -NoTypeInformation
Save-Json (Join-Path $out 'r1-r9-pending.json') $areas

if ($verified -ne 4) { throw 'Not all four deployment bundles were accepted by the offline audit.' }
Write-Host "`nPASS: P359 four deployment evidence bundles hash-verified by v09948full."
Write-Host 'IMPORTANT: This is evidence verification, not independent acceptance or exploitability confirmation.'
Write-Host "Manifest: $manifestPath"
Write-Host "Full audit: $reviewPath"
Write-Host "R1-R9 gaps: $(Join-Path $out 'r1-r9-pending.csv')"
