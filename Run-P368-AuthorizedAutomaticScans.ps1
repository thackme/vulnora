# P368: Explicitly authorized, bounded Vulnora lab scans.
# Run from the Vulnora repository; PHP fixtures must already be hosted on the selected loopback port.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][switch]$ApproveAuthorizedLab,
    [string]$LocalBase = 'http://127.0.0.1:8080',
    [string]$DvwaUrl = '',
    [string]$OutputDir = 'p368-automatic-results'
)
$ErrorActionPreference = 'Stop'
$repo = (Get-Location).Path
if (-not (Test-Path (Join-Path $repo 'go.mod'))) { throw 'Run from the Vulnora repository root.' }
$exe = Join-Path $repo 'vulnora.exe'
if (-not (Test-Path $exe)) { throw 'vulnora.exe is missing. Run: go build -o vulnora.exe ./cmd/vulnora' }
if (-not $LocalBase.StartsWith('http://127.0.0.1:') -and -not $LocalBase.StartsWith('http://localhost:')) { throw 'LocalBase must be an explicitly owned loopback HTTP lab.' }
$out = Join-Path $repo $OutputDir
New-Item -ItemType Directory -Force -Path $out | Out-Null
$reports = New-Object System.Collections.Generic.List[string]
$results = New-Object System.Collections.Generic.List[object]
function Run-Scan([string]$name, [string[]]$arguments) {
    $report = Join-Path $out ($name + '.json')
    Write-Host "Running $name ..." -ForegroundColor Cyan
    & $exe scan @arguments -output $report
    $code = $LASTEXITCODE
    if ($code -eq 0 -and (Test-Path $report)) {
        $data = Get-Content $report -Raw | ConvertFrom-Json
        $reports.Add($report)
        $results.Add([pscustomobject]@{
            name = $name; status = $data.status; errors = $data.stats.errors
            active = $data.stats.active_requests; findings = @($data.findings).Count
            observations = @($data.observations).Count; report = $report
        })
    } else {
        $results.Add([pscustomobject]@{ name=$name; status='command_failed'; errors=$code; active=$null; findings=$null; observations=$null; report=$report })
        Write-Warning "$name did not complete; exit=$code. Remaining targets continue."
    }
}
$common = @('-scope','path','-active','-authorize-lab','-max-pages','12','-max-requests','100','-max-active-requests','24','-timeout','5s')
$root = $LocalBase.TrimEnd('/')
Run-Scan 'php-general' (@('-u',"$root/") + $common)
Run-Scan 'php-fi-positive' (@('-u',"$root/fi/",'-fi-canary','canary.txt','-fi-marker','VULNORA_CANARY_SAFE_2026_ABC') + $common)
Run-Scan 'php-fi-secure' (@('-u',"$root/fi-secure/",'-fi-canary','canary.txt','-fi-marker','VULNORA_CANARY_SAFE_2026_ABC') + $common)
if (Test-Path (Join-Path $repo 'r3-retrieval-control.json')) {
    Run-Scan 'r3-upload-policy' (@('-u',"$root/r3lab/",'-r3-control-file','r3-retrieval-control.json') + $common)
} else { Write-Warning 'R3 control config absent: skipping optional R3 upload controls.' }
if (Test-Path (Join-Path $repo 'r4-control.json')) {
    Run-Scan 'r4-deserialization-controls' (@('-u',"$root/r4lab/reader.php",'-r4-control-file','r4-control.json') + $common)
} else { Write-Warning 'R4 control config absent: skipping optional R4 POST controls.' }
$previousR8Approval = $env:VULNORA_R8_LIFECYCLE_APPROVED
$env:VULNORA_R8_LIFECYCLE_APPROVED='YES'
try {
    Run-Scan 'r8-session-lifecycle' (@('-u',"$root/r8-session-fixture.php",'-max-pages','1','-max-requests','18','-max-active-requests','10','-timeout','5s','-scope','path','-active','-authorize-lab'))
} finally {
    if ($null -eq $previousR8Approval) { Remove-Item Env:VULNORA_R8_LIFECYCLE_APPROVED -ErrorAction SilentlyContinue }
    else { $env:VULNORA_R8_LIFECYCLE_APPROVED = $previousR8Approval }
}
Run-Scan 'php-verified-chain' (@('-u',"$root/",'-workflows','examples/php-cross-chain','-workflow-ids','php-cross-weakness-vulnerable','-auto-probes=false','-scope','path','-active','-authorize-lab','-max-pages','1','-max-requests','20','-max-active-requests','10','-timeout','5s'))
if ($DvwaUrl) {
    if ($DvwaUrl -notmatch '^http://(?:10\.|192\.168\.|172\.(?:1[6-9]|2[0-9]|3[01])\.)') { throw 'DVWA URL must be a private HTTP lab host.' }
    $dvwa = $DvwaUrl.TrimEnd('/') + '/'
    $dvwaArgs = @('-u',$dvwa,'-scope','path','-active','-authorize-lab','-max-pages','20','-max-requests','150','-max-active-requests','24','-timeout','5s')
    if ($env:VULNORA_SESSION_COOKIE) {
        $dvwaArgs += @('-session-cookie-env','VULNORA_SESSION_COOKIE','-session-verify-url',($dvwa+'vulnerabilities/xss_r/'),'-session-verify-marker','Reflected Cross Site Scripting (XSS)')
    }
    else { Write-Warning 'DVWA cookie not configured; results may cover login page only. Authenticated workflows will be skipped.' }
    Run-Scan 'dvwa-authorized-auto' $dvwaArgs
}
$results | Export-Csv (Join-Path $out 'scan-status.csv') -NoTypeInformation
if ($reports.Count -gt 0) {
    $inputs = $reports -join ','
    & $exe evidence-report -inputs $inputs -output (Join-Path $out 'evidence-summary.json') -markdown (Join-Path $out 'evidence-summary.md') -html (Join-Path $out 'evidence-summary.html')
    if ($LASTEXITCODE -ne 0) { Write-Warning 'Offline evidence-report failed; individual scan reports are preserved.' }
}
$results | Format-Table name,status,errors,active,findings,observations -AutoSize
Write-Host "Saved individual results and offline summary under: $out"
Write-Host 'IMPORTANT: This is functional evidence, not formal 31/31 approval. Review R2/R4 applicability and Track B separately.'
